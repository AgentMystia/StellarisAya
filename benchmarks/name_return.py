"""Complete ordered name trials with all aligned caller stack positions represented equally."""
from argparse import ArgumentParser
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

from patcher import build
from verification import name_return as verify,name_entry_native as driver
from verification.root_flow import require
from . import name_short as stats


NAMES=verify.NAMES
ORDER=[v for i in range(5) for row in (NAMES[i:]+NAMES[:i],) for v in (row,row[::-1])]
STEPS=(1,181,95,253,77,193,217,63,119,9)
START=(0,173,121,41,75,3,211,71,196,133)
FILE=verify.PLAN.with_name("name-return.json")


def inputs():
    saved=json.loads(verify.PROOF.read_bytes())
    require(saved["sources"]==verify.sources() and saved["driver"]==build.digest(verify.driver().encode()) and
            set(saved["programs"])==set(NAMES) and set(saved["variants"])==set("BE"),"build provenance")
    p=saved["programs"]
    require(p["O"]["image"]==verify.product.ORIGINAL and p["J"]==p["O"]|dict(image=verify.base.GATE.PREVIOUS)
            and p["C"]["image"]==verify.product.reference()["sha256"],"control identity")
    for label,item in saved["variants"].items():
        events=item["native"]["events"]
        f=item["manifest"]
        require(p[label]["image"]==f["sha256"] and p[label]["gate"]==f["code"] and
                events["counts"]["flags"]==events["counts"]["stack_diff"]==events["changed_words"]==0 and
                events["converged"]==2112 and events["interventions"]==32,"observation failure")
    return {f.name:build.digest(f.read_bytes()) for f in (verify.PROOF,Path(__file__),Path(stats.__file__))},p


def validate(folder,programs):
    require((folder/"proof.json").read_bytes()==verify.PROOF.read_bytes(),"rebuild incomplete")
    versions=verify.product.VERSIONS|dict(C="v32c")
    for k,v in programs.items():
        program=folder/"fixtures"/k/"parent"
        require(build.digest(program.read_bytes())==v["executable"],"caller identity")
        if k in versions:
            image=folder/versions[k]/"stellaris"
            require(build.digest(image.read_bytes())==v["image"],"image changed")


def unpack(rows,j):
    result={}
    for idx,block in zip(range(19),rows,strict=True):
        expect=((18-idx if j&1 else idx)+j//2*5)%19
        work=256 if ((5<=expect<=10 and expect!=7) or 12<=expect<=17) else 16
        return_value,visits=driver.RESULTS[expect]
        key=driver.TASKS[expect]
        times=result[key]=[None]*256
        require(len(block)==256,"position count")
        for i,(t,offset,reps,total,calls,ns) in enumerate(block):
            loc=(START[j]+17*expect+i*STEPS[j])%256
            require((t,offset,reps,total,calls)==(expect,loc*16,work,work*return_value,(work+8)*visits)
                    and type(ns) is int and ns>0 and times[loc] is None,"offset request")
            times[loc]=ns
    require(len(result)==19,"coverage")
    return result


def collect(raw):
    files,programs=inputs()
    require(raw["programs"]==programs and raw["sources"]==files and raw["orders"]==ORDER and
            raw["cpu"]==31 and len(raw["runs"])==50,"identity")
    reports={k:{v:[] for v in NAMES} for k in driver.TASKS}
    for idx,run in enumerate(raw["runs"]):
        j,m=divmod(idx,5)
        variant=ORDER[j][m]
        require((run["round"],run["variant"])==(j,variant),"run order")
        raw="".join(" ".join(map(str,row))+"\n" for block in run["tasks"] for row in block)
        require(sha256(raw.encode()).hexdigest()==run["stdout"],"transcript mismatch")
        for k,ns in unpack(run["tasks"],j).items():
            reports[k][variant].append(ns)
    return reports


def compare(data,control,variant):
    left,right=data[control],data[variant]
    aggregate=stats.compare(list(map(sum,left)),list(map(sum,right)))
    faster=[]
    slower=[]
    warning=[]
    worst=None
    for pos,(base,new) in enumerate(zip(zip(*left,strict=True),zip(*right,strict=True),strict=True)):
        point=stats.compare(base,new)
        if point["direction"]=="faster":
            faster.append(16*pos)
        if point["direction"]=="slower":
            slower.append(16*pos)
        if point["warning"]:
            warning.append(16*pos)
        if worst is None or point["median"]>worst[1]:
            worst=(pos*16,point["median"])
    return dict(group=aggregate,fast=len(faster),slow=slower,warn=warning,worst=worst)


def report(raw):
    rows=collect(raw)
    out={k:{b+t:compare(s,b,t) for b in "OJC" for t in "BE"} for k,s in rows.items()}
    scores={}
    for t in "BE":
        summaries=[(k,b,v[b+t]) for b in "OJ" for k,v in out.items()]
        main=[v["group"] for k,_,v in summaries if k in ("none","scattered")]
        good=all(m["direction"]=="faster" for m in main)
        losses=[[k,b] for k,b,v in summaries if v["group"]["direction"]=="slower"]
        bad=[[k,b,len(v["slow"])] for k,b,v in summaries if v["slow"]]
        alerts=[[k,b] for k,b,v in summaries if v["group"]["warning"]]
        upper=max(out[k]["O"+t]["group"]["median"] for k in ("none","scattered"))
        scores[t]=dict(main=good,losses=losses,position_losses=bad,warnings=alerts,upper=upper,
                       eligible=good and not losses and not bad)
    viable=[k for k in "BE" if scores[k]["eligible"]]
    best=min(viable,key=lambda k:scores[k]["upper"]) if viable else None
    return out,scores,best


def measure(folder,other):
    require(__debug__ and not (folder/"proof.json").samefile(other/"proof.json"),"two builds")
    files,programs=inputs()
    for p in (folder,other):
        validate(p,programs)
    for k in NAMES:
        driver.check(folder/"fixtures"/k,"parent")
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"CPU")
    data=dict(sources=files,programs=programs,orders=ORDER,cpu=31,runs=[])
    with (folder/"samples.jsonl").open("xb") as log:
        for j,seq in enumerate(ORDER):
            for k in seq:
                raw=subprocess.check_output([folder/"fixtures"/k/"parent",str(j)])
                rows=[list(map(int,s.split())) for s in raw.splitlines()]
                parsed=[rows[i:i+256] for i in range(0,len(rows),256)]
                unpack(parsed,j)
                item=dict(round=j,variant=k,tasks=parsed,stdout=sha256(raw).hexdigest())
                log.write((json.dumps(item,separators=(",",":"))+"\n").encode())
                log.flush()
                data["runs"].append(item)
            print(j+1,seq,flush=True)
    for p in (folder,other):
        validate(p,programs)
    require(inputs()==(files,programs),"changed provenance")
    with (folder/"times.json").open("x") as out:
        print(json.dumps(data,separators=(",",":")),file=out)
    return data


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("time","report"))
    cli.add_argument("file",type=Path,nargs="?",default=FILE)
    cli.add_argument("--other",type=Path)
    arg=cli.parse_args()
    data=measure(arg.file,arg.other) if arg.action=="time" else json.loads(arg.file.read_bytes())
    result,scores,chosen=report(data)
    for tag,table in result.items():
        print(tag,*(f"{k} {v['group']['median']:+.2f}% {v['group']['direction']} {v['fast']}/{len(v['slow'])}"
                    for k,v in table.items()))
    print(scores,chosen)
