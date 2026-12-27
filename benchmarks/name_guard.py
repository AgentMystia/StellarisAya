"""Full parent measurements of the guarded names with a resolved Linux PLT."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from patcher import name_guard as linked
from verification import name_guard as verifier
from verification.root_flow import require
from . import name_chain as chain,name_minimum as prior,name_parent as parent,name_short


NAMES=verifier.NAMES
ORDER=[o for j in range(4) for row in (NAMES[j:]+NAMES[:j],) for o in (row,row[::-1])]
PROOF=verifier.ROOT/"evidence/proof-name-guard.json"
FILE=verifier.PLAN.with_name("name-guard.json")


def identities():
    return {p.name:parent.digest(p) for p in (PROOF,verifier.PLAN,Path(__file__),Path(parent.__file__),
            Path(prior.__file__),Path(chain.__file__),Path(name_short.__file__),parent.HERE/"name_parent.cpp",
            parent.META)}


def evidence():
    data=json.loads(PROOF.read_bytes())
    require(data["original"]==parent.ORIGINAL and data["parent"]==linked.PREVIOUS and
            data["sources"]==verifier.evidence() and set(data["programs"])==set(NAMES),"controlled products")
    for k in "PL":
        result=data["variants"][k]
        require(all(result["harness"]["signals"][arm]["counts"]["stack_diff"]==0
                    for arm in ("small","rows")) and result["manifest"]["sha256"]==data["programs"][k]["image"]
                and result["manifest"]["code"]==data["programs"][k]["gate"],"signal or gate change")
    return data


def review(data):
    info=evidence()
    require(data["sources"]==identities() and data["cpu"]==31 and data["order"]==ORDER and
            data["programs"]==info["programs"] and len(data["runs"])==32,"measurement provenance")
    samples={k:{v:[] for v in NAMES} for k in parent.TASKS}
    for i,row in enumerate(data["runs"]):
        n,j=divmod(i,4)
        key=ORDER[n][j]
        require((row["round"],row["version"])==(n,key),"incorrect pairing")
        for task,res in zip(prior.tasks(n),row["tasks"],strict=True):
            t,reps,value,calls,ns=res
            require(t==task and (value,calls)==parent.EXPECTED[t] and
                    reps==(8192 if 5<=t<=10 and t!=7 else 512) and type(ns) is int and ns>0,"task mismatch")
            samples[parent.TASKS[t]][key].append(ns/reps)
    table={}
    for t,series in samples.items():
        require(all(len(s)==8 for s in series.values()),"partial sample")
        row=table[t]={k:dict(typical=median(s),worst=max(s),spread=100*(max(s)-min(s))/median(s))
                      for k,s in series.items()}
        for base in "OJ":
            for new in "PL":
                cmp=name_short.compare(series[base],series[new])
                row[base+new]=cmp|dict(warning=cmp["slower"]>=7)
    summary={}
    for k in "PL":
        main=all(table[t][base+k]["direction"]=="faster" for t in ("none","scattered") for base in "OJ")
        losses={base:[t for t,v in table.items() if v[base+k]["direction"]=="slower"] for base in "OJ"}
        warnings={base:[t for t,v in table.items() if v[base+k]["warning"]] for base in "OJ"}
        summary[k]=dict(main=main,losses=losses,warnings=warnings,eligible=main and not any(losses.values()))
    return table,summary


def display(data):
    table,status=review(data)
    for t,r in table.items():
        print(t,*(round(r[v]["typical"],2) for v in NAMES),
              *(f"{k} {r[k]['median']:+.3f}% {r[k]['slower']} {r[k]['direction']}"
                for k in ("OP","OL","JP","JL")))
    print(status)


def validate(folder,info):
    require((folder/"proof.json").read_bytes()==PROOF.read_bytes(),"different build evidence")
    for k,p in info["programs"].items():
        require(parent.digest(folder/"fixtures"/k/"parent")==p["executable"],"changed parent")
        if k in linked.VERSIONS:
            require(parent.digest(folder/linked.VERSIONS[k]/"stellaris")==p["image"],"changed product")


def time(folder,other):
    require(__debug__ and folder!=other,"need independent builds")
    info=evidence()
    validate(folder,info)
    validate(other,info)
    for k in NAMES:
        prior.checked(folder/"fixtures"/k,"parent")
    os.sched_setaffinity(0,{prior.CPU})
    require(os.sched_getaffinity(0)=={31},"affinity")
    out=dict(programs=info["programs"],cpu=31,order=ORDER,sources=identities(),runs=[])
    with (folder/"runs.jsonl").open("x") as f:
        for n,order in enumerate(ORDER):
            for k in order:
                raw=subprocess.check_output([folder/"fixtures"/k/"parent",str(n)],text=True)
                row=dict(version=k,round=n,tasks=[list(map(int,v.split())) for v in raw.splitlines()])
                out["runs"].append(row)
                print(json.dumps(row,separators=(",",":")),file=f,flush=True)
            print(n+1,order,flush=True)
    for target in (folder,other):
        validate(target,info)
    with (folder/"times.json").open("xb") as f:
        f.write(parent.blob(out))
    display(out)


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
