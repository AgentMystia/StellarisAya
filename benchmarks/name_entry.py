"""Measure pre-dispatch versus delayed dispatch at 19 name lookup workloads."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from patcher import build
from verification import name_entry as verify
from verification.name_entry_native import RESULTS,TASKS,check,runner
from verification.root_flow import require
from . import name_short as old


NAMES=verify.NAMES
ORDERS=[v for j in range(4) for k in (NAMES[j:]+NAMES[:j],) for v in (k,k[::-1])]
FILE=verify.PLAN.with_name("name-entry.json")


def sources():
    return {p.name:build.digest(p.read_bytes()) for p in (Path(__file__),verify.PLAN,verify.PROOF,Path(old.__file__))}


def manifest():
    p=json.loads(verify.PROOF.read_bytes())
    require(p["sources"]==verify.evidence() and p["runner"]==build.digest(runner().encode())
            and set(p["programs"])==set(NAMES),"inputs")
    for k,meta in p["variants"].items():
        require(meta["manifest"]["code"]==p["programs"][k]["gate"] and
                meta["manifest"]["sha256"]==p["programs"][k]["image"] and
                meta["native"]["events"]["counts"]["stack_diff"]==0,"behavior")
    return p


def validate(folder,m):
    require((folder/"proof.json").read_bytes()==verify.PROOF.read_bytes(),"build verification")
    for k,v in m["programs"].items():
        require(build.digest((folder/"fixtures"/k/"parent").read_bytes())==v["executable"],"executable")
        if k in verify.VERSIONS:
            require(build.digest((folder/verify.VERSIONS[k]/"stellaris").read_bytes())==v["image"],"program")


def review(raw):
    require(raw["sources"]==sources() and raw["programs"]==manifest()["programs"] and raw["orders"]==ORDERS
            and len(raw["runs"])==32 and raw["cpu"]==31 and len(TASKS)==len(RESULTS)==19,"invalid receipt")
    times={n:{k:[] for k in NAMES} for n in TASKS}
    for index,row in enumerate(raw["runs"]):
        i,j=divmod(index,4)
        tag=ORDERS[i][j]
        require((row["round"],row["tag"])==(i,tag),"changed sequence")
        for n,data in zip(range(19),row["tasks"],strict=True):
            expected=((18-n if i&1 else n)+i//2*5)%19
            t,reps,result,calls,ns=data
            count=8192 if (5<=t<=10 and t!=7) or 12<=t<=17 else 512
            require(t==expected and count==reps and (result,calls)==RESULTS[t] and
                    type(ns) is int and ns>0,"different work")
            times[TASKS[t]][tag].append(ns/reps)
    rows={}
    for key,x in times.items():
        require(all(len(v)==8 for v in x.values()),"missing task")
        row=rows[key]={k:dict(typical=median(v),worst=max(v),spread=100*(max(v)-min(v))/median(v))
                       for k,v in x.items()}
        for base in "OJ":
            for new in "HD":
                info=old.compare(x[base],x[new])
                row[base+new]=info|dict(warning=info["slower"]>=7)
    result={}
    for k in "HD":
        main=all(rows[t][b+k]["direction"]=="faster" for t in ("none","scattered") for b in "OJ")
        losses={b:[t for t,v in rows.items() if v[b+k]["direction"]=="slower"] for b in "OJ"}
        warnings={b:[t for t,v in rows.items() if v[b+k]["warning"]] for b in "OJ"}
        worst=max(v[b+k]["median"] for v in rows.values() for b in "OJ")
        result[k]=dict(main=main,losses=losses,eligible=main and not any(losses.values()),warnings=warnings,worst=worst)
    eligible=[k for k in "HD" if result[k]["eligible"]]
    target=min(eligible,key=lambda k:result[k]["worst"]) if eligible else None
    return rows,result,target


def display(raw):
    rows,scores,target=review(raw)
    for name,r in rows.items():
        print(name,*(round(r[k]["typical"],2) for k in NAMES),*(f"{k} {r[k]['median']:+.2f}% "
              f"{r[k]['slower']} {r[k]['direction']}" for k in ("OH","OD","JH","JD")))
    print(scores,"choice",target)


def time(folder,other):
    require(folder!=other and __debug__,"separate builds")
    m=manifest()
    for p in (folder,other):
        validate(p,m)
    for k in NAMES:
        check(folder/"fixtures"/k,"parent")
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"affinity")
    data=dict(orders=ORDERS,programs=m["programs"],cpu=31,sources=sources(),runs=[])
    with (folder/"runs.jsonl").open("x") as f:
        for i,group in enumerate(ORDERS):
            for k in group:
                raw=subprocess.check_output([folder/"fixtures"/k/"parent",str(i)],text=True)
                record=dict(round=i,tag=k,tasks=[list(map(int,line.split())) for line in raw.splitlines()])
                data["runs"].append(record)
                print(json.dumps(record,separators=(",",":")),file=f,flush=True)
            print(i,group,flush=True)
    for p in (folder,other):
        validate(p,m)
    with (folder/"times.json").open("x") as f:
        print(json.dumps(data,sort_keys=True,indent=1),file=f)
    display(data)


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
