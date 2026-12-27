"""Independent inputs for the M default years. No game or timed program is run."""
from argparse import ArgumentParser
from itertools import combinations
import json
from pathlib import Path
import re
from zipfile import ZipFile

from benchmarks.guarded_years import G,M,VISIBLE,summarize
from .annual_counter_path import require
from .annual_counter_report import (ROOT,LIVE,EVIDENCE,day_bounds,describe,digest,fingerprint,load,
                                     read_run,recorded,saved_read,sha)
from .motion_counter_path import anchored,controllers,connected,pair


DATE="2310.03.25"
LATE="2320.03.25"
SUFFIX=Path("home/.local/share/Paradox Interactive/Stellaris/save games")
RETAINED=("autosave_2318.01.01","autosave_2318.07.01","autosave_2319.01.01",
          "autosave_2319.07.01","autosave_2320.01.01")


def distinct(path,owner):
    require(path.resolve().is_relative_to(LIVE.resolve()),"outside isolated logs")
    stat=path.stat()
    key=stat.st_dev,stat.st_ino
    require(key not in owner,"duplicate isolated record")
    owner.add(key)


def field(data,key):
    prefix=b"\n"+key+b"="
    a=data.find(prefix)
    require(a>=0 and data.find(prefix,a+1)<0,"missing or ambiguous top-level field")
    b=a+len(prefix)
    return data[b:data.index(b"\n",b)].strip()


def save_data(folder,label,expected,seen,*,archive_hash=None):
    """Read only the isolated archive. Keep member identities separate from ZIP identity."""
    path,=(folder/SUFFIX).glob("*/"+label+".sav")
    require(path.resolve().is_relative_to(LIVE.resolve()),"nonlocal archive")
    if archive_hash is None:
        distinct(path,seen)
    packed=sha(path.read_bytes())
    require(archive_hash is None or packed==archive_hash,"changed input file")
    date=label.removeprefix("autosave_")
    def scalar(k):
        x=int(field(state,k))
        require(-(1<<31)<=x<1<<32,"invalid serialized word")
        return x&0xffffffff
    with ZipFile(path) as z:
        require(sorted(z.namelist())==["gamestate","meta"],"wrong archive")
        meta=z.read("meta")
        state=z.read("gamestate")
    require(field(state,b"date")==field(meta,b"date")==f'"{date}"'.encode("ascii"),"date disagreement")
    parts={k:dict(bytes=len(v),sha256=sha(v)) for k,v in (("gamestate",state),("meta",meta))}
    require(expected is None or parts==expected,"changed saved bytes")
    pos=dict(tick=scalar(b"tick"),count=scalar(b"random_count"),seed=scalar(b"random_seed"))
    require(pos["tick"]<10,"wrong paused tick")
    return dict(position=pos,members=parts,packed=packed)


def pos(state):
    return {k:state[k] for k in ("tick","count","seed")}


def matched(left,right):
    return {k:left[k]==right[k] for k in VISIBLE}


def annual(cohort,date,seen):
    code="m"+date[:4]
    name=cohort.version+"-"+code
    screen=load(ROOT/"benchmarks"/(name+".json"))
    forks=load(EVIDENCE/(name+"-forks.json"))
    require(screen["date"]==date and screen["mode"]=="sim" and
            screen["summary"]==summarize(screen,cohort=cohort) and forks["screen"]==digest(screen)
            and screen["products"]==cohort.products and forks["code"]==code and
            forks["order"]==list(cohort.order),"screen identity or order")
    require(not forks["separation"]["insufficient"],"missing original day check")
    data={}
    for row in screen["runs"]:
        k=row["label"]
        lab=LIVE/row["tag"]
        start,end,trace,record=read_run(lab,"sim",row["image"],screen["save"],date,seen)
        require(digest(start)==screen["start"] and fingerprint(end)==row["end"]["paused_sha256"]
                and record==forks["profiles"][k],"record mismatch")
        history=digest({field:row[field] for field in VISIBLE})
        require(k in forks["groups"][history],"changed complete history")
        saves=forks["archives"]
        annual=saves[end["date"]]
        require(annual["position"][k]==pos(end) and
                annual["entries"][k]=={part:v["sha256"] for part,v in row["end"]["archive"].items()},
                "anniversary archive")
        automatic={label:saved_read(label,item["position"][k],start["seed"])
                   for label,item in saves.items() if label.startswith("autosave_")}
        require(len(automatic)==2 and len(saves)==3,"missing annual observations")
        data[k]=dict(states=(start,end),traces=(trace,),automatic={0:tuple(automatic[a] for a in sorted(automatic))},
                     history=history,profile=record,record=row,folder=lab)
    return data,screen,forks


def year_pair(x,y,keys,before,prior=None):
    """Pair the same two launches throughout. Retain the old day result."""
    obs=dict(zip(keys,(x,y),strict=True))
    require(x["states"][0]==y["states"][0]==before,"different opening state")
    raw=describe({k:r["traces"][0] for k,r in obs.items()},before,full=True)
    if prior:
        key="/".join(keys)
        history=prior["separation"]["by_pair"][key]
        require(raw["day_only"]["first"]==((history["day"],history["gap"]) if history else None),
                "old day gate")
    fixed={k:anchored((r["traces"][0],),r["states"][:2]) for k,r in obs.items()}
    for k,r in obs.items():
        if 0 in r["automatic"]:
            fixed[k+"-saves"]=r["automatic"][0]
    saved=pair(fixed,before,x["states"][1])
    require(saved["drop"]>=raw["minimum_peak_drop"],"adding observations decreased the lower bound")
    result=dict(samples=raw,bounded=saved,controllers=controllers(x["states"][1],y["states"][1]))
    if prior:
        a,b=keys
        result["visible"]=matched(x["record"],y["record"])
        result["save_agreement"]={key:dict(position=value["position"][a]==value["position"][b],
                                             gamestate=value["entries"][a]["gamestate"]==value["entries"][b]["gamestate"],
                                             meta=value["entries"][a]["meta"]==value["entries"][b]["meta"])
                                  for key,value in prior["archives"].items()}
    return result


def late():
    seen=set()
    output={}
    shared=None
    for cohort in (M,G):
        data,screen,forks=annual(cohort,LATE,seen)
        common=screen["save"],screen["start"],screen["settings"],screen["content"]
        require(shared is None or shared==common,"different late inputs")
        shared=common
        rows=output[cohort.version]=dict(screen=forks["screen"],pairs={},
                original_pairs=[["A1",cohort.role+"1"],[cohort.role+"2","A2"]],
                profiles={k:dict(tag=r["record"]["tag"],history=r["history"],trace=r["profile"]["sha256"],
                                 count=r["states"][1]["count"]) for k,r in data.items()})
        for a,b in combinations(cohort.order,2):
            if cohort==G and "R" in (a[0],b[0]):
                continue
            rows["pairs"][a+"/"+b]=year_pair(data[a],data[b],(a,b),data[a]["states"][0],forks)
    return dict(start=shared[1],save=shared[0],settings=shared[2],trials=output)


def decade_receipt(cohort):
    data=load(EVIDENCE/(cohort.version+"-decade.json"))
    require([row["tag"] for row in data["runs"]]==[cohort.prefix+"d"+k for k in ("A",cohort.role)] and
            [row["product"] for row in data["runs"]]==[cohort.products[k] for k in ("A",cohort.role)],
            "different decade labels")
    for row in data["runs"]:
        done=load(LIVE/row["tag"]/"complete.json")
        require(done["mode"]=="natural10" and done["final"]["date"]==LATE and done["final"]["tick"]==0
                and not done["final"]["run_active"] and len(row["checkpoints"])==len(row["seconds"])==10,
                "incomplete decade")
        require(tuple(sorted(row["retained_autosaves"]))==RETAINED,"unexpected retained set")
    a,b=data["runs"]
    require(data["annual"]==[{key:x[key]==y[key] for key in x}
                             for x,y in zip(a["checkpoints"],b["checkpoints"],strict=True)],
            "different historical checkpoint comparison")
    fields=("checkpoints","retained_autosaves","inputs","decisions_sha256","effects_sha256",
            "errors_sha256","game_log")
    require(data["different"]==[k for k in fields if a[k]!=b[k]],"different historical gate")
    return data


def archive_bank():
    """Expensive part only. Never retain campaign text, numbers identifying objects or filenames."""
    sources={c.version:decade_receipt(c) for c in (G,M)}
    late_run=load(ROOT/"benchmarks/v28m-m2320.json")
    require(summarize(late_run,cohort=M)==late_run["summary"],"different independent start")
    lab=LIVE/late_run["runs"][0]["tag"]
    seen=set()
    stock=save_data(lab,LATE,None,seen,archive_hash=late_run["save"])
    initial=load(lab/"year00.json")
    require(digest(initial)==late_run["start"] and initial["date"]==LATE and
            initial["seed"]==stock["position"]["seed"],"wrong standalone start")
    result=dict(standalone=dict(saved=stock,loaded=pos(initial)),runs={})
    for version,record in sources.items():
        for run in record["runs"]:
            folder=LIVE/run["tag"]
            expected={item["date"]:item["archive"] for item in run["checkpoints"]}
            expected.update(run["retained_autosaves"])
            files={key:save_data(folder,key,spec,seen) for key,spec in expected.items()}
            for state in run["checkpoints"]:
                current=files[state["date"]]["position"]
                require(current["tick"]==0 and current["count"]==state["global_count"],"anniversary count")
            end=files[LATE]
            result["runs"][run["tag"]]=dict(decade=digest(record),files=files,
                    same_input_file=end["packed"]==stock["packed"],
                    same_members=end["members"]==stock["members"],
                    same_calendar_and_count=end["position"]==stock["position"],
                    same_as_loaded=end["position"]==pos(initial))
    return result


def profile_shape(meta):
    return dict(samples=meta["rows"],days=meta["days"],sha256=meta["sha256"],
                retreats=meta["retreats"],tick_decreases=meta["tick_retreats"])


def log_segments(lines,inputs,states,record):
    """Keep selections and effects interleaved, split only at observed completion lines."""
    chunks=[[]]
    totals={"decision":[],"effect":[]}
    elapsed=[]
    text=[]
    for row in lines:
        clean=re.sub(r"^\[\d\d:\d\d:\d\d\]","",row)
        if "Performance run took" in clean:
            match=re.search(r"Performance run took ([0-9]+(?:\.[0-9]+)?)s$",clean)
            require(match and float(match.group(1))>0,"invalid completion")
            elapsed.append(float(match.group(1)))
            clean=clean[:match.start(1)]+"<duration>"
            chunks.append([])
        text.append(clean)
        for token,kind in (("eventcommands.cpp","decision"),("effect_impl.cpp","effect")):
            if token in row:
                body=row.partition("]: ")[-1]
                totals[kind].append(body)
                chunks[-1].append((kind,body))
    require(len(chunks)==len(states) and elapsed==record["seconds"] and
            digest(text)==record["game_log"] and digest(totals["decision"])==record["decisions_sha256"] and
            digest(totals["effect"])==record["effects_sha256"],"changed completion, event or decision")
    require(len(inputs)==record["input_count"] and digest(inputs)==record["inputs"],"input history")
    edges=[(r["day"],r["tick"]) for r in states]
    attempts=[[] for _ in edges[1:]]
    ties=[[] for _ in edges]
    last=edges[0]
    for line in inputs:
        day,tick,response=line.split(maxsplit=2)
        key=int(day),int(tick)
        require(last<=key<=edges[-1] and 0<=key[1]<10 and
                re.fullmatch(r"Return|\(\d+, \d+\)",response),"unordered interaction")
        last=key
        if key in edges:
            ties[edges.index(key)].append(line)
        else:
            i,=(j for j in range(len(attempts)) if edges[j]<key<edges[j+1])
            attempts[i].append(line)
    def summary(items):
        return dict(count=len(items),ordered=digest(items))
    return dict(between_completions=[dict(decisions=sum(k=="decision" for k,_ in chunk),
                                         effects=sum(k=="effect" for k,_ in chunk),ordered=digest(chunk))
                                     for chunk in chunks],
                inputs_between_pauses=list(map(summary,attempts)),inputs_on_pauses=list(map(summary,ties)))


def decade_runs(cohort,bank,seen):
    record=decade_receipt(cohort)
    daily=load(EVIDENCE/(cohort.version+"-daily.json"))
    require(daily["version"]==cohort.version and daily["decade"]==digest(record) and
            len(daily["years"])==10,"wrong independent daily evidence")
    result={}
    for side,row in enumerate(record["runs"]):
        folder=LIVE/row["tag"]
        saved=bank["runs"][row["tag"]]
        require(saved["decade"]==daily["decade"],"wrong archive bank")
        ident=load(folder/"identity.json")
        require(ident["image"]==row["product"] and ident["save"]==record["save"] and
                ident["date"]==DATE and ident["arguments"]==["-loadrandomseed"] and
                ident["observer"] is None and ident["tick_trace"] is False,"wrong launch mode")
        for name in ("identity.json","complete.json"):
            distinct(folder/name,seen)
        states=[]
        traces=[]
        for i in range(11):
            file=folder/f"year{i:02d}.json"
            distinct(file,seen)
            state=load(file)
            require(load(folder/f"options{i:02d}.json")==dict(ai=1,workers=1) and
                    state["tick"]==(0 if i else 6) and state["date"]==f"{2310+i}.03.25" and
                    not state["run_active"] and state["day"]==831684+360*i and state["ai"],"annual checkpoint")
            if i==0:
                require(digest(state)==record["start"],"different starting state")
                states.append(state)
                continue
            prior=daily["years"][i-1]
            checkpoint=row["checkpoints"][i-1]
            manual=saved["files"][state["date"]]
            require(prior["year"]==i and prior["first_day"]==states[-1]["day"] and
                    prior["date"]==checkpoint["date"]==state["date"] and
                    state["seed"]==states[-1]["seed"] and digest(state)==checkpoint["paused"] and
                    state["count"]==checkpoint["global_count"] and len(state["ai"])==checkpoint["controllers"]
                    and manual["position"]==pos(state) and manual["members"]==checkpoint["archive"],
                    "changed annual state or save")
            for part in ("gamestate","meta"):
                values=manual["members"][part]
                require(values["sha256"]==prior["saves"][part]["hashes"][side] and
                        values["bytes"]==prior["saves"][part]["sizes"][side],"old archive verification")
            path=folder/f"year{i:02d}.trace"
            distinct(path,seen)
            trace,meta=recorded(path,states[-1])
            require(profile_shape(meta)==prior["profile"][side],"different retained observations")
            states.append(state)
            traces.append(trace)
        final=load(folder/"complete.json")["final"]
        require(final=={k:states[-1][k] for k in ("day","date","tick","count","seed","run_active","target_day")}
                |dict(ai=None),"different final checkpoint")
        observed={}
        for label in RETAINED:
            item=saved["files"][label]
            require(item["members"]==row["retained_autosaves"][label],"retained archive digest")
            r=saved_read(label,item["position"],states[0]["seed"])
            idx=(r.day-states[0]["day"])//360
            require(0<=idx<10 and states[idx]["day"]<r.day<states[idx+1]["day"],"wrong autosave year")
            observed.setdefault(idx,[]).append(r)
        log=(folder/SUFFIX).parent/"logs/game.log"
        distinct(log,seen)
        actions=folder/"input.log"
        if actions.exists():
            distinct(actions,seen)
        groups=log_segments(log.read_text(errors="replace").splitlines(),
                            actions.read_text().splitlines() if actions.exists() else [],states,row)
        result[row["tag"]]=dict(states=states,traces=traces,automatic=observed,receipt=row,events=groups)
    return result,record,daily


def row_at(read):
    return [read.day,read.tick,read.count]


def continuity(run):
    """Report both sides of each pause, even if a sampled row coincides with it."""
    snapshots=run["states"]
    notes=[]
    for i,item in enumerate(snapshots):
        left=run["traces"][i-1][-1] if i else None
        right=run["traces"][i][0] if i<len(snapshots)-1 else None
        notes.append(dict(date=item["date"],checkpoint=[item["day"],item["tick"],item["count"]],
                          completed_rows=len(run["traces"][i-1]) if i else 0,
                          prior=row_at(left) if left else None,next=row_at(right) if right else None,
                          counts_to_pause=item["count"]-left.count if left else None,
                          counts_after_pause=right.count-item["count"] if right else None,
                          net_since_prior=item["count"]-snapshots[i-1]["count"] if i else None,
                          controllers=len(item["ai"]),
                          marks=[row_at(x) for x in run["automatic"].get(i-1,())]))
    return notes


def check_old_pair(left,right,old,prior):
    x=controllers(left,right)
    require(x==dict(common=old["common"],different=old["different"],only_left=len(old["only_left"]),
                    only_right=len(old["only_right"]),fields=old["fields"]),"controller disagreement")
    require((prior["date"],prior["controllers"],prior["global_count"],prior["paused"])==
            (left["date"]==right["date"],len(left["ai"])==len(right["ai"]),
             left["count"]==right["count"],left==right),"annual comparison")


def decade_pair(runs,bank,record=None,daily=None):
    a,b=runs
    left,right=runs.values()
    x,y=left["states"],right["states"]
    paths=connected(runs)
    years=[]
    for i in range(10):
        date=x[i+1]["date"]
        naked={k:r["traces"][i] for k,r in runs.items()}
        d=day_bounds(*naked.values(),x[i]["day"])
        raw=pair(naked,x[i],x[i+1])
        require(d["largest"]<=raw["drop"]<=paths["years"][i]["drop"],"weaker nested check")
        saves=[bank["runs"][k]["files"][date] for k in runs]
        same={part:saves[0]["members"][part]==saves[1]["members"][part] for part in ("gamestate","meta")}
        old_delta=y[i]["count"]-x[i]["count"]
        new_delta=y[i+1]["count"]-x[i+1]["count"]
        row=dict(date=date,observed=raw,day_only=d,start_delta=old_delta,
                 delta=new_delta,net_change_difference=new_delta-old_delta,same_paused=x[i+1]==y[i+1],
                 same_archive=same,controllers=controllers(x[i+1],y[i+1]))
        if daily is not None:
            old=daily["years"][i]
            prior=record["annual"][i]
            check_old_pair(x[i+1],y[i+1],old["controllers"],prior)
            require(prior["archive"]==all(same.values()),"save agreement")
            cost=old["solution"]
            if cost["base"]==[0,0]:
                require(d["usable"]==cost["covered"] and d["separate"]==cost["separated"]
                        and d["largest"]==(cost["peak"]["gap"] if cost["peak"] else 0),
                        "day-only control")
            row["prior_minimum_total_extra"]=cost["extra"]
        years.append(row)
    require(sum(v["net_change_difference"] for v in years)==years[-1]["delta"],"counter accounting")
    parts=("checkpoints","retained_autosaves","inputs","decisions_sha256","effects_sha256",
           "errors_sha256","game_log")
    return dict(runs=[a,b],years=years,with_checkpoints=paths,
                same_history_fields={k:left["receipt"][k]==right["receipt"][k] for k in parts},
                same_event_windows={k:[u==v for u,v in zip(left["events"][k],right["events"][k],strict=True)]
                                    for k in left["events"]},
                same_retained={name:left["receipt"]["retained_autosaves"][name]==
                                     right["receipt"]["retained_autosaves"][name] for name in RETAINED})


def years(bank):
    seen=set()
    out=dict(bank=digest(bank),runs={},trials={},first_year_controls={},cross={})
    all_runs={}
    reference=None
    for cohort in (G,M):
        data,report,prior=decade_runs(cohort,bank,seen)
        key=cohort.version
        shared=report["save"],report["settings"],report["start"],report["content"]
        require(reference is None or reference==shared,"different default inputs")
        reference=shared
        all_runs.update(data)
        for label,run in data.items():
            out["runs"][label]=dict(calendar=continuity(run),events=run["events"])
        out["trials"][key]=decade_pair(data,bank,report,prior)|dict(
            decade=digest(report),daily=digest(prior),different=report["different"])
        # A stand-alone year does not include years 2..10. Its autosaves
        # still exist, whereas the first decade year's autosaves do not.
        one,screen,_=annual(cohort,DATE,seen)
        require((screen["save"],screen["settings"],screen["start"],screen["content"])==shared,
                "unmatched first-year input")
        for label,run in data.items():
            for suffix in ("1","2"):
                other=one[label[-1]+suffix]
                tag=other["record"]["tag"]
                q=year_pair(run,other,(label,tag),run["states"][0])
                q.update(same_paused=run["states"][1]==other["states"][1],
                         same_anniversary=run["receipt"]["checkpoints"][0]["archive"]==
                                           other["record"]["end"]["archive"])
                out["first_year_controls"][label+"/"+tag]=q
    for a,b in (("eq11dA","eq25dA"),("eq11dG","eq25dM")):
        out["cross"][a+"/"+b]=decade_pair({k:all_runs[k] for k in (a,b)},bank)
    return out


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("section",choices=("late","archives","years"))
    parser.add_argument("--bank",type=Path,default=EVIDENCE/"v28m-counter-archives.json")
    args=parser.parse_args()
    if args.section=="late":
        result=late()
    elif args.section=="archives":
        result=archive_bank()
    else:
        result=years(load(args.bank))
    print(json.dumps(result,ensure_ascii=False,indent=1,sort_keys=True))
