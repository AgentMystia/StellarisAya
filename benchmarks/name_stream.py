"""Ten balanced rounds including the measured H entry and more repetitions per task."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from patcher import build,name_stream as product
from verification import name_stream as verify
from verification.name_entry_native import RESULTS,TASKS,check
from verification.root_flow import require
from . import name_short


NAMES=verify.NAMES
ORDER=[v for i in range(5) for seq in (NAMES[i:]+NAMES[:i],) for v in (seq,seq[::-1])]
FILE=verify.PLAN.with_name("name-stream.json")


def files():
    return {p.name:build.digest(p.read_bytes()) for p in (verify.PROOF,Path(__file__),verify.PLAN,
                                                           Path(name_short.__file__))}


def info():
    data=json.loads(verify.PROOF.read_bytes())
    require(data["sources"]==verify.sources() and data["workload"]==build.digest(verify.native.driver().encode())
            and set(data["programs"])==set(NAMES) and set(data["variants"])==set(product.VERSIONS)
            and data["original"]==product.ORIGINAL and data["parent"]==verify.GATE.PREVIOUS,"provenance")
    programs=data["programs"]
    require(programs["H"]["image"]==product.basis()["sha256"] and programs["O"]["image"]==data["original"]
            and programs["J"]==programs["O"]|dict(image=data["parent"]),"control")
    for k,v in data["variants"].items():
        events=v["native"]["events"]
        require(programs[k]["image"]==v["manifest"]["sha256"] and programs[k]["gate"]==v["manifest"]["code"]
                and events["counts"]["flags"]==events["counts"]["stack_diff"]==0 and
                (events["interventions"],events["converged"])==(32,2112) and
                events["changed_words"]==(0 if k=="C" else 32),"guard mismatch")
    return data


def validate(folder,meta):
    require((folder/"proof.json").read_bytes()==verify.PROOF.read_bytes(),"not identical")
    images=product.VERSIONS|{"H":"v31h"}
    for k,p in meta["programs"].items():
        require(build.digest((folder/"fixtures"/k/"parent").read_bytes())==p["executable"],"harness")
        if k in images:
            require(build.digest((folder/images[k]/"stellaris").read_bytes())==p["image"],"linked image")


def summary(raw):
    comparison=info()
    require(raw["sources"]==files() and raw["programs"]==comparison["programs"] and raw["cpu"]==31 and
            raw["orders"]==ORDER and len(raw["runs"])==50,"inputs")
    times={t:{key:[] for key in NAMES} for t in TASKS}
    for i,row in enumerate(raw["runs"]):
        j,pos=divmod(i,5)
        k=ORDER[j][pos]
        require((row["round"],row["variant"])==(j,k),"changed program order")
        for loc,values in zip(range(19),row["tasks"],strict=True):
            t,reps,result,calls,ns=values
            expect=((18-loc if j&1 else loc)+j//2*5)%19
            work=32768 if ((5<=t<=10 and t!=7) or 12<=t<=17) else 2048
            require(t==expect and reps==work and (result,calls)==RESULTS[t] and type(ns) is int and ns>0,
                    "changed work")
            times[TASKS[t]][k].append(ns/work)
    by={}
    for t,x in times.items():
        require(all(len(y)==10 for y in x.values()),"short batch")
        row=by[t]={k:dict(typical=median(y),worst=max(y),spread=100*(max(y)-min(y))/median(y))
                   for k,y in x.items()}
        for base in "OJH":
            for k in "CU":
                row[base+k]=name_short.compare(x[base],x[k])
    candidates={}
    for k in "CU":
        def where(pred):
            return {base:[t for t,vals in by.items() if pred(vals[base+k])] for base in "OJH"}
        warnings=where(lambda x:x["warning"])
        losses=where(lambda x:x["direction"]=="slower")
        positive=all(by[t][b+k]["direction"]=="faster" for b in "OJ" for t in ("none","scattered"))
        gains=positive and not (losses["O"] or losses["J"])
        different=comparison["variants"][k]["native"]["events"]["changed_words"]
        candidates[k]=dict(scores=positive,losses=losses,warnings=warnings,performance=gains,
                           changed_slots=different,eligible=gains and not different)
    return by,candidates


def display(raw):
    table,decision=summary(raw)
    for t,row in table.items():
        print(t,*(round(row[k]["typical"],2) for k in NAMES),
              *(f"{k} {row[k]['median']:+.2f}% {row[k]['slower']} {row[k]['direction']}"
                for k in ("OC","OU","JC","JU","HC","HU")))
    print(decision)


def time(folder,other):
    require(folder!=other and __debug__ and not (folder/"proof.json").samefile(other/"proof.json"),
            "independent builds")
    meta=info()
    for target in (folder,other):
        validate(target,meta)
    for k in NAMES:
        require(not (folder/"fixtures"/k/"parent").samefile(other/"fixtures"/k/"parent"),
                "shared parent program")
        check(folder/"fixtures"/k,"parent")
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"CPU")
    result=dict(orders=ORDER,cpu=31,sources=files(),programs=meta["programs"],runs=[])
    with (folder/"runs.jsonl").open("x") as f:
        for j,order in enumerate(ORDER):
            for k in order:
                data=subprocess.check_output([folder/"fixtures"/k/"parent",str(j)],text=True)
                row=dict(round=j,variant=k,tasks=[list(map(int,v.split())) for v in data.splitlines()])
                result["runs"].append(row)
                print(json.dumps(row,separators=(",",":")),file=f,flush=True)
            print(j+1,order,flush=True)
    for target in (folder,other):
        validate(target,meta)
    with (folder/"times.json").open("x") as f:
        print(json.dumps(result,indent=1,sort_keys=True),file=f)
    display(result)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("time","report"))
    cli.add_argument("file",type=Path,nargs="?",default=FILE)
    cli.add_argument("--other",type=Path)
    args=cli.parse_args()
    if args.action=="time":
        time(args.file.resolve(strict=True),args.other.resolve(strict=True))
    else:
        display(json.loads(args.file.read_bytes()))
