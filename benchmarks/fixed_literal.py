"""Run five verified arithmetic variants on regular and irregular fixed inputs."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
import subprocess

from patcher import build
from verification import fixed_literal as proof
from verification.root_flow import require
from . import fixed_coordinate as prior
from .resource_signed import compare
from .fixed_coordinate import native,HERE


NAMES=prior.NAMES+[x+"/"+y for x in ("unit","integral","alternating","zeros","multiples")
                  for y in ("separate","feed")]
KEYS=proof.KEYS
ORDER=tuple(s for i in range(5) for row in (KEYS[i:]+KEYS[:i],) for s in (row,row[::-1]))
CERT=proof.HERE/"fixed-literal.json"
PLAN=HERE/"fixed-literal-plan.zh-CN.md"
CASES=HERE/"fixed_literal.inc"
CONTROL=HERE/"fixed-coordinate.json"


def driver():
    text=prior.SOURCE.read_text()
    marker="            default: std::abort();"
    require(text.count(marker)==text.count("group<5;")==1,"driver changed")
    return text.replace(marker,CASES.read_text()+"\n"+marker).replace("group<5;","group<10;").encode()


def inputs():
    history=json.loads(CONTROL.read_bytes())
    require(prior.analyze(history)["next"]=="X","wrong previous comparison")
    receipt=json.loads(CERT.read_bytes())
    sources={str(p.relative_to(HERE.parent)):build.digest(p.read_bytes()) for p in
             (Path(__file__),CASES,PLAN,CONTROL,CERT,Path(proof.__file__),Path(prior.__file__),
              HERE/"resource_signed.py")}
    require(receipt["observations"]==build.digest(proof.NATIVE.read_bytes()) and
            receipt["arithmetic"]==build.digest(proof.PROOF.read_bytes()),"wrong base functions")
    return history,receipt,sources


def launch(folder,identity,check):
    require(build.digest((folder/"trial").read_bytes())==identity,"wrong executable")
    out=subprocess.check_output(["./trial"]+(["check"] if check else []),cwd=folder,timeout=60)
    rows=[list(map(int,line.split())) for line in out.splitlines()]
    require(len(rows)==len(NAMES) and all(n==2**21 and (t==0 if check else t>0)
                                        for n,source,expected,t in rows),"wrong case")
    return [r[:-1] for r in rows],[r[-1] for r in rows]


def validate(data):
    history,proofs,expected=inputs()
    require(data["cpu"]==31 and data["sources"]==expected and data["driver"]==build.digest(driver()) and
            data["records"][:10]==history["records"] and len(data["records"])==len(NAMES) and
            len({a for n,a,b in data["records"]})==10,"changed comparison")
    require(all(r[0]==2**21 and r[1]==data["records"][i^1][1] for i,r in enumerate(data["records"])),
            "case order")
    require(data["functions"]=={k:proofs["programs"][k]["digest"] for k in KEYS} and
            set(data["programs"])==set(KEYS) and len(set(data["programs"].values()))==5,"unverified binary")
    return data["records"]


def prepare(stock,folder):
    _,receipt,src=inputs()
    raw=stock.read_bytes()
    require(build.digest(raw)==proof.ORIGINAL,"different source")
    folder.mkdir(mode=0o700)
    body=driver()
    data=dict(sources=src,cpu=31,functions={},programs={},driver=build.digest(body))
    for k in KEYS:
        path=folder/k
        code=proof.segment(raw,k)
        meta=native.assemble(path,code,body,wrapper=".intel_syntax noprefix",name="trial")
        data["functions"][k]=build.digest(code)
        program=data["programs"][k]=meta["program"]
        answers,_=launch(path,program,True)
        require(meta["outside"]==data.setdefault("outside",meta["outside"]) and
                answers==data.setdefault("records",answers) and
                data["functions"][k]==receipt["programs"][k]["digest"],"different function or driver")
    validate(data)
    with (folder/"inputs.json").open("x") as out:
        print(json.dumps(data,indent=1,sort_keys=True),file=out)
    print(build.digest((folder/"inputs.json").read_bytes()))


def analyze(data):
    cases=validate(data)
    times={k:[] for k in KEYS}
    for (i,k),row in zip(((i,k) for i,order in enumerate(ORDER) for k in order),data["runs"],strict=True):
        values=row["times"]
        require((i,k)==(row["group"],row["key"]) and len(values)==len(cases) and
                all(type(v) is int and v>0 for v in values),"process sequence")
        times[k].append(values)
    summary={}
    for j,name in enumerate(NAMES):
        bucket={k:[r[j] for r in t] for k,t in times.items()}
        summary[name]={k:{b:compare(x,bucket[b],cases[j][0]) for b in "OX"} for k,x in bucket.items()}
    warnings={k:{b:[name for name,r in summary.items() if r[k][b]["slow"]>=9] for b in "OX"} for k in proof.NEW}
    primary=[n for n in NAMES if n.split("/")[0] in ("zero","unit","full")]
    eligible=[k for k in "VUZ" if not warnings[k]["O"]
              and all(summary[n][k]["O"]["direction"]=="faster" for n in primary)]
    def rank(k):
        return max(r[k]["O"]["median_pct"] for r in summary.values())
    return dict(rows=summary,warnings=warnings,eligible=eligible,next=min(eligible,key=rank,default=None))


def measure(folder,second):
    payload=(folder/"inputs.json").read_bytes()
    require(folder.resolve()!=second.resolve() and payload==(second/"inputs.json").read_bytes(),"independence")
    data=json.loads(payload)
    records=validate(data)
    for k in KEYS:
        a,b=[root/k/"trial" for root in (folder,second)]
        require(not a.samefile(b) and a.read_bytes()==b.read_bytes() and
                build.digest(a.read_bytes())==data["programs"][k],"different builds")
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"affinity")
    data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as log:
        for i,order in enumerate(ORDER):
            for k in order:
                answers,times=launch(folder/k,data["programs"][k],False)
                require(answers==records,"inputs or outputs")
                row=dict(group=i,key=k,times=times)
                print(json.dumps(row,separators=(",",":")),file=log,flush=True)
                data["runs"].append(row)
            print(i+1,len(data["runs"]),flush=True)
    result=analyze(data)
    with (folder/"times.json").open("x") as dst:
        print(json.dumps(data,indent=1,sort_keys=True),file=dst)
    print(result["eligible"],result["next"])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path)
    cli.add_argument("--other",type=Path)
    args=cli.parse_args()
    if args.action=="prepare":
        prepare(args.stock,args.folder)
    elif args.action=="time":
        measure(args.folder,args.other)
    else:
        print(json.dumps(analyze(json.loads(args.folder.read_bytes())),indent=1))
