"""Offline fleet arrival and clock cross-checks. No game process or new input."""
from argparse import ArgumentParser
import json
from pathlib import Path
import re
from struct import iter_unpack
from zipfile import ZipFile

from patcher import ORIGINAL
from benchmarks.guarded_years import G, M
from .annual_counter_path import Model, require
from .annual_counter_report import HEADER, anchors, recorded, sha
from .motion_counter_records import LIVE, ROOT, EVIDENCE, SUFFIX, digest, field, load


EFFECT="common/scripted_effects/caravaneer_scripted_effects.txt"
EVENTS="events/caravaneer_events.txt"
SOURCES={EFFECT:"25ef0c45ef6e04bc519e4cc127dc2675b76fe77193a4bd41fd7ade942d92c76d",
         EVENTS:"3e783a3e9fb7151d5338f3ab4b193d2440a0c47ce245e01828c6859b6fab2f9d"}
OUTPUT=EVIDENCE/"caravan-history.json"
MARCH="2311.03.25"
JAN="autosave_2311.01.01"
JUL="autosave_2310.07.01"
DECADES=("eq11dA","eq11dG","eq25dA","eq25dM")
EXTRA=("eq11dG","eq25dM","eq25m2310M1","eq25m2310M2")
DETAIL=("wt25yb","eq25m2310A1","eq25m2310A2","ay9Y02O","accessMidO")+EXTRA[2:]


def date(raw):
    y,m,d=map(int,raw.split("."))
    require(1<=m<=12 and 1<=d<=30,"date")
    return f"{y:04d}.{m:02d}.{d:02d}"


def detours(rows):
    require(rows and len(rows)%3==0,"partial branch")
    result=[]
    for i in range(0,len(rows),3):
        when=date(rows[i][0])
        require([(date(d),int(k)) for d,k in rows[i:i+3]]==
                [(when,k) for k in (1822,1825,1853)],"wrong route")
        require(not result or result[-1]<=when,"out of order")
        result.append(when)
    return result


def branch(lab,*,manual=False):
    log=((lab/SUFFIX).parent/"logs/game.log").read_text(errors="replace")
    first,boundary,_=log.partition("Performance run took")
    require(bool(boundary)!=manual,"wrong annual completion marker")
    rows=re.findall(r"\[([0-9.]+)\] Log effect, "+re.escape(EFFECT)+
                    r":(\d+) @ scripted effect fleet1_continue_journey\b",first)
    require(len(rows)==first.count("@ scripted effect fleet1_continue_journey "),"unparsed callback")
    return detours(rows)


def fleet(data):
    nl=b"\r\n" if b"\r\nfleet=\r\n" in data else b"\n"
    named=rb'saved_event_target=\s*\{\s*type=fleet\s+id=(\d+)\s+opener_id=\d+\s+name="caravaneer_fleet1_fleet"'
    require(re.findall(named,data)==[b"123"],"wrong caravan fleet")
    base=data.index(nl+b"fleet="+nl+b"{"+nl)
    stop=data.index(nl+b"}"+nl,base)
    i=data.index(nl+b"\t123="+nl+b"\t{"+nl,base,stop)+len(nl)
    j=data.index(nl+b"\t}"+nl,i,stop+len(nl))+len(nl)+2
    raw=data[i:j]
    require(raw.count(b'arrival_effect="fleet1_continue_journey"')==1,"arrival handler")
    target,=re.findall(rb"\bauto_move_target=(\d+)",raw)
    orders=list(map(int,re.findall(rb"\border_id=(\d+)",raw)))
    path=raw.split(b"movement_manager=",1)[1].split(b"path=",1)[1]
    stamp=re.search(rb'\bdate=\s*"([0-9.]+)"',path)[1].decode()
    orbit=re.findall(rb"current_order=\s*\{\s*orbit_planet_order=\s*\{\s*orbitable=\s*\{\s*planet=(\d+)",raw)
    require((not orbit and len(orders)==1) or
            (orbit==[target] and len(orders)==2 and orders[0]==orders[1]+1),"command mismatch")
    entry=dict(fleet=sha(raw),target=int(target),orders=orders,path=date(stamp))
    if not orbit:
        require(b"current_order=" not in raw,"unknown active order")
        previous,=re.findall(rb"\borbit=\s*\{\s*orbitable=\s*\{\s*planet=(\d+)",raw)
        entry["prior_orbit"]=int(previous)
    return entry


def snapshot(lab,label,packed=None,*,members=None):
    f,=(lab/SUFFIX).glob("*/"+label+".sav")
    require(f.resolve().is_relative_to(LIVE.resolve()) and
            (packed is None or sha(f.read_bytes())==packed),"archive source")
    with ZipFile(f) as z:
        require(sorted(z.namelist())==["gamestate","meta"],"members")
        data,meta=z.read("gamestate"),z.read("meta")
        require(field(data,b"date")==field(meta,b"date")==
                ('"'+label.removeprefix("autosave_")+'"').encode(),"save date")
    if members is not None:
        require(members.setdefault(label,(data,meta))==(data,meta),"different uncompressed members")
    return dict(member=sha(data),meta=sha(meta),**fleet(data))


def check_order(events,state,label):
    due=[d for d in events if d<=label.removeprefix("autosave_")]
    expected=44+len(due)
    if state["orders"]==[expected,expected-1]:
        return "active"
    require(due and due[-1]==label and state["orders"]==[expected-1],"unexpected order count")
    return "same_day_no_active_order"


def eligible(lab,initial,image,save):
    paths=[lab/key for key in ("identity.json","complete.json","year00.json","year01.json",
                                "options00.json","options01.json")]
    if not all(p.is_file() for p in paths):
        return False
    identity=load(paths[0])
    if identity.get("save")!=save or identity.get("image")!=image:
        return False
    _,start,end,a,b=map(load,paths[1:])
    return start==initial and end["date"]==MARCH and a==b and a.get("ai")==1


def tape(lab,initial,record):
    home=lab/"home"
    ident=load(lab/"identity.json")
    spec=ident["lab_trade"]
    source=LIVE/spec["source"]/"home"
    require(ident["observer_delay_ms"]==125 and ident["lab_layout"]=="0x555555554000"
            and ident["image"]==record["product"] and spec["source"] in ("eq06bA","wall25y2310"),
            "unexpected input")
    for key,file in (("log","foreign.tsv"),("seconds","seconds.bin")):
        data=(home/file).read_bytes()
        require(sha(data)==spec[key] and data==(source/file).read_bytes(),"substituted tape")
    rows=[list(map(int,x.split())) for x in (home/"foreign.tsv").read_bytes().splitlines()]
    require(len(rows)==spec["calls"] and [x[1] for x in rows]==
            [t for t, in iter_unpack("<Q",data)],"different returned seconds")
    data=(home/"ticks.bin").read_bytes()
    cursor=n=k=0
    while cursor<len(data):
        *_,a,b=HEADER.unpack_from(data,cursor)
        cursor+=HEADER.size+32*a+4*b
        n+=a
        k+=b
    trace=anchors(data,initial,dict(ticks_sha256=record["ticks"],controller_records=n,unattached_ids=k))
    if lab.name==record["tag"]:
        raw=(home/"predicates.tsv").read_bytes()
        p=[list(map(int,x.split())) for x in raw.splitlines()]
        require(sha(raw)==record["raw"] and [x[:3] for x in p]==[[x[0],*x[2:]] for x in rows],
                "predicate binding")
        return spec,trace,p
    return spec,trace,None


def replay(source,initial,panel):
    results={}
    traces={}
    decisions={}
    for key,entry in source["predicates"].items():
        require(entry["history_equal"] and entry["ticks"]["ticks"]==3594
                and entry["ticks"]["global_changes"]==entry["ticks"]["ai_changes"]==0,"clock control")
        reference=None
        tags=[]
        members={}
        for side in ("stock","product"):
            record=entry[side]
            require(record["product"]==(ORIGINAL if side=="stock" else M.products["M"]),"wrong replay")
            for tag in (record["previous"],record["tag"]):
                tags.append(tag)
                lab=LIVE/tag
                spec,trace,p=tape(lab,initial,record)
                require(eligible(lab,initial,record["product"],source["save"]),"control launch")
                if tag not in panel:
                    panel[tag]=dict(events=branch(lab),march=snapshot(lab,MARCH),
                                    workers=load(lab/"options00.json")["workers"],image=record["product"])
                for name,label in (("jan",JAN),("jul",JUL),("march",MARCH)):
                    item=snapshot(lab,label,members=members)
                    require(panel[tag].setdefault(name,item)==item,"changed archive")
                state=panel[tag]
                for name,label in (("jul",JUL),("jan",JAN),("march",MARCH)):
                    state["phase"]=check_order(state["events"],state[name],label)
                sample=(state["events"],*[state[k]["fleet"] for k in ("jul","jan","march")])
                signature=sample,spec["log"],spec["seconds"],record["ticks"]
                require(reference is None or reference==signature,"input-conditioned fleet disagreement")
                reference=signature
                traces[key]=trace
                if p is not None:
                    require(key not in decisions or decisions[key]==p,"different predicate history")
                    decisions[key]=p
        recorded=panel[spec["source"]]
        require(recorded["image"]==ORIGINAL and recorded["workers"]==0,"not a serial stock recording")
        for name,label in (("jul",JUL),("jan",JAN),("march",MARCH)):
            item=snapshot(LIVE/spec["source"],label,members=members)
            require(recorded.setdefault(name,item)==item,"changed source archive")
            check_order(recorded["events"],recorded[name],label)
        require(reference[0]==(recorded["events"],*[recorded[k]["fleet"] for k in ("jul","jan","march")]),
                "different fleet from input producer")
        results[key]=dict(source=spec["source"],calls=spec["calls"],seconds=spec["seconds"],
                          log=spec["log"],ticks=record["ticks"],tags=tags)
    x,y=(panel[results[k]["tags"][0]] for k in ("N","O"))
    require(x["jul"]["fleet"]==y["jul"]["fleet"] and x["jan"]["target"]!=y["jan"]["target"]
            and x["march"]["target"]!=y["march"]["target"],"wrong-tape control")
    a,b=decisions["N"],decisions["O"]
    at=next(i for i,(u,v) in enumerate(zip(a,b)) if u[7]!=v[7])
    require(all(u[:5]==v[:5] for u,v in zip(a[:at+1],b[:at+1])),"different request parameters")
    first=next((u.day,u.tick,u.count,v.count) for u,v in zip(traces["N"],traces["O"]) if u.count!=v.count)
    arrival=[[u.tick,u.count,v.count] for u,v in zip(traces["N"],traces["O"]) if u.day==831833]
    return dict(groups=results,request=at+1,step=a[at][0],first_global=first,arrival=arrival),traces


def compare(traces,initial):
    for tag in DECADES[2:]:
        traces[tag]=recorded(LIVE/tag/"year01.trace",initial)[0]
    first=12*initial["day"]+initial["tick"]
    last=12*(initial["day"]+360)
    groups=[("eq25dA","eq25dM")]+[(k,t) for k in ("N","O") for t in DECADES[2:]]
    def bound(keys,day):
        return Model([[r for r in traces[key] if r.day<=day] for key in keys],first,last).solve().drop
    return {"/".join(keys):{str(day):bound(keys,day) for day in (831787,831833,831862,831900)}
            for keys in groups}


def report(capture=False):
    for file,expected in SOURCES.items():
        require(sha((ROOT.parent.parent/"game"/file).read_bytes())==expected,"script identity")
    source=load(EVIDENCE/"v28m-clock.json")
    launch=load(ROOT/"benchmarks/v28m-m2310.json")
    initial=load(LIVE/"eq25dM/year00.json")
    require(digest(initial)==launch["start"]==source["start"] and source["save"]==launch["save"],
            "different launch")
    events=load(EVIDENCE/"v28m-counter-events.json")
    if capture:
        tags=[p.parent.name for p in sorted(LIVE.glob("*/identity.json"))
              if eligible(p.parent,initial,ORIGINAL,source["save"])]
    else:
        tags=load(OUTPUT)["original"]
    require(len(tags)==len(set(tags)) and all(Path(tag).name==tag for tag in tags),"duplicate")
    initial_state=snapshot(LIVE/"eq25dA","2310.03.25",source["save"])
    check_order([],initial_state,"2310.03.25")
    panel={}
    for tag in tags+list(EXTRA):
        lab=LIVE/tag
        image=ORIGINAL if tag in tags else (G.products["G"] if tag=="eq11dG" else M.products["M"])
        require(eligible(lab,initial,image,source["save"]),"launch identity")
        route=branch(lab)
        state=snapshot(lab,MARCH)
        row=panel[tag]=dict(workers=load(lab/"options00.json")["workers"],events=route,march=state,
                            phase=check_order(route,state,MARCH),image=image)
        if tag in DETAIL:
            for key,label in (("jul",JUL),("jan",JAN)):
                row[key]=snapshot(lab,label)
                check_order(route,row[key],label)
        if tag in DECADES:
            prior=events[tag]
            require(route==detours([(r["date"],r["line"]) for r in prior["period1"] if
                                   r.get("source")==EFFECT]),"opening events")
            row["first_input"]=prior["first_input"]
    conditioned,traces=replay(source,initial,panel)
    return dict(original=tags,panel=panel,opening=initial_state,source_hashes=SOURCES,
                clock=digest(source),events=digest(events),inputs=conditioned,drop=compare(traces,initial))


def local_probe(tag,*,require_phase=True):
    """Read a stopped two-step diagnostic. Never substitute it for an annual record."""
    require(re.fullmatch("[A-Za-z0-9_-]+",tag),"isolated label")
    lab=LIVE/tag
    launch=load(lab/"identity.json")
    old=load(ROOT/"benchmarks/v28m-m2310.json")
    require(launch["save"]==old["save"] and launch["arguments"]==["-loadrandomseed"] and
            launch["image"] in (ORIGINAL,M.products["M"]) and not launch["tick_trace"]
            and launch.get("observer") is None and not (lab/"input.log").exists(),"probe identity")
    dates=["2310.03.25","2310.08.25","2310.09.25"]
    for i,d in enumerate(dates):
        state=load(lab/f"year{i:02d}.json")
        require(state["date"]==d and state["tick"]==6 and not state["run_active"] and
                load(lab/f"options{i:02d}.json")==dict(ai=1,workers=1),"wrong diagnostic boundary")
        if not i:
            require(digest(state)==old["start"],"unexpected first state")
    route=branch(lab,manual=True)
    snapshots={}
    for stamp in dates[1:]:
        s=snapshot(lab,stamp)
        snapshots[stamp]=dict(phase=check_order(route,s,stamp),**s)
    expected=route[0]=="2310.08.24" and sum(d<=dates[1] for d in route)==1 and route[-1]<=dates[2]
    if require_phase:
        require(expected,"unexpected number or date of interventions")
    return dict(image=launch["image"],tag=tag,method="fast_forward",route=route,
                expected_phase=expected,match_dates=route==load(OUTPUT)["panel"]["eq25dM"]["events"],
                states=snapshots)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group()
    group.add_argument("--capture",action="store_true",help="enumerate a fresh local cohort")
    group.add_argument("--probe",help="read an isolated two-step diagnostic after exit")
    group.add_argument("--record-probe",help="retain the observation even when the expected date failed")
    opts=parser.parse_args()
    result=(local_probe(opts.record_probe,require_phase=False) if opts.record_probe else
            local_probe(opts.probe) if opts.probe else report(opts.capture))
    print(json.dumps(result,sort_keys=True,indent=1))
