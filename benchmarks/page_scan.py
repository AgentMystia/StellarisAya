"""Order-preserving table queries with a fixed first scalar read."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
from statistics import median
from unittest.mock import patch
import json
import os

from patcher import build,page_scan as product
from verification import page_scan,page_scan_paths,page_scan_cases
from verification.root_flow import require
from . import countdown as prior,ordered_scan as parent

OLD=("O","R","C","D16","P16")
NEW=product.VARIANTS
ALL=OLD+NEW
ORDERS=tuple(v for i in range(len(ALL)) for row in (ALL[i:]+ALL[:i],) for v in (row,row[::-1]))
PLAN=parent.HERE/"page-scan-plan.zh-CN.md"
SAVED=parent.HERE/"countdown.json"
CPU=31


def sources():
    files=(Path(__file__),PLAN,SAVED,product.SOURCE,
           *(Path(x.__file__) for x in (product,page_scan,page_scan_cases,page_scan_paths)))
    return prior.sources()|{str(p.resolve().relative_to(PLAN.parents[1])):build.digest(p.read_bytes())
                            for p in files}


def history():
    recorded=json.loads(SAVED.read_bytes())
    prior.summarize(recorded)
    return recorded


def verify(data):
    require(data["sources"]==sources() and data["cpu"]==CPU,"changed procedure or CPU")
    previous=history()
    require(data["answers"]==previous["answers"] and data["work"]==previous["work"]
            and data["cases"]==previous["cases"],"different workloads")
    programs=data["programs"]
    require(tuple(programs)==ALL and len(set(p["executable"] for p in programs.values()))==len(ALL),
            "missing or duplicate program")
    for k in OLD:
        require(programs[k]==previous["programs"][k],"different historical program",k)
    for k in NEW:
        row=programs[k]
        stats=row["verified"]
        require(stats["guarded"]==(k!="F16") and set(stats["sites"])==set(product.SITES),
                "different scan",k)
        for name in product.SITES:
            require(stats["sites"][name]["obligations"]==int(k[1:])+3 and
                    bool(stats["sites"][name]["different_faults"])==(k=="F16"),
                    "unverified path",k,name)


def prepare(out,stock,new,old):
    out.mkdir(mode=0o700)
    dry=out/"dry"
    dry.mkdir()
    c=prior.RUNNER.read_text()
    start=c.index("static uint64_t now(void) {")
    stop=c.index("\n}",start)+2
    (dry/prior.RUNNER.name).write_text(c[:start]+
        "static uint64_t now(void) { static uint64_t t; return ++t; }"+c[stop:])
    historical=history()
    paths=dict(O=stock,R=parent.PRIVATE/"v9/stellaris",C=parent.PRIVATE/"v21b/stellaris")
    paths.update({k:old/k/"stellaris" for k in ("D16","P16")})
    stats=dict(cpu=CPU,sources=sources(),programs={},answers=historical["answers"],
               work=prior.WORK,cases=list(prior.CASES))
    raw=stock.read_bytes()
    for k in ALL:
        if k in OLD:
            path=paths[k]
            expected=historical["programs"][k]
            image=path.read_bytes()
            require(build.digest(image)==expected["image"],"different control",k)
            proof=expected["verified"]
        else:
            path=new/k/"stellaris"
            recorded=(new/k/"page_scan.json").read_bytes()
            image=path.read_bytes()
            current=page_scan.verify(raw,image,k)
            require(recorded==(json.dumps(current,sort_keys=True,indent=1)+"\n").encode(),
                    "different linked proof",k)
            proof=dict(guarded=current["guarded"],digest=build.digest(recorded),sites={
                name:dict(bytes=row["bytes"],obligations=len(row["candidate"]["answers"]),
                          different_faults=current["faults"][name]["totals"]["different"])
                for name,row in current["sites"].items()})
        digest=build.digest(image)
        with patch.object(parent,"HERE",dry):
            parent.link_checked(path,dry/k,prior.LENGTHS,prior.WORK,image,digest)
        values,times=prior.ordered(parent.sample(dry/k/"parent",prior.LENGTHS))
        require(values==stats["answers"] and set(times)=={1},"wrong arguments, output or calls",k)
        clock=parent.link_checked(path,out/k,prior.LENGTHS,prior.WORK,image,digest)
        stats["programs"][k]=clock|dict(verified=proof)
        print("checked",k,digest,flush=True)
    verify(stats)
    with (out/"preflight.json").open("x") as f:
        f.write(json.dumps(stats)+"\n")


def measure(out):
    data=json.loads((out/"preflight.json").read_bytes())
    verify(data)
    os.sched_setaffinity(0,{CPU})
    require(os.sched_getaffinity(0)=={CPU},"wrong CPU")
    data["machine"]=next(x.split(":",1)[1].strip() for x in Path("/proc/cpuinfo").read_text().splitlines()
                         if x.startswith("model name"))
    data["runs"]=[]
    with (out/"runs.jsonl").open("x") as file:
        for i,order in enumerate(ORDERS):
            for k in order:
                program=out/k/"parent"
                require(build.digest(program.read_bytes())==data["programs"][k]["executable"],"program changed")
                values,times=prior.ordered(parent.sample(program,prior.LENGTHS))
                trial=dict(k=i,key=k,ns=times)
                file.write(json.dumps(trial)+"\n")
                file.flush()
                require(values==data["answers"],"value or side-effect changed",i,k)
                data["runs"].append(trial)
    summarize(data)
    with (out/"result.json").open("x") as f:
        f.write(json.dumps(data,separators=(",",":")).replace('},{"k":','},\n{"k":')+"\n")
    return data


def summarize(data):
    verify(data)
    require(len(data["runs"])==len(ALL)*len(ORDERS),"missing run")
    records={k:[] for k in ALL}
    for index,row in enumerate(data["runs"]):
        i,j=divmod(index,len(ALL))
        k=ORDERS[i][j]
        require(row["k"]==i and row["key"]==k and len(row["ns"])==len(prior.CASES) and
                all(type(v) is int and v>0 for v in row["ns"]),"invalid order or record",k)
        records[k].append(row["ns"])
    output={}
    for i,label in enumerate(prior.CASES):
        values={k:[r[i] for r in records[k]] for k in ALL}
        spread={k:100*(max(xs)-min(xs))/median(xs) for k,xs in values.items()}
        calls=data["answers"][i][0]
        task=output[label]={}
        for key,v in values.items():
            stats=task[key]=dict(ns=median(v)/calls,worst=max(v)/calls,spread=spread[key])
            for k in (*OLD,"F16"):
                changes=[100*(a/b-1) for a,b in zip(v,values[k],strict=True)]
                pct=median(changes)
                direction="mixed"
                if abs(pct)>max(spread[key],spread[k]):
                    if max(changes)<0:
                        direction="faster"
                    elif min(changes)>0:
                        direction="slower"
                count=sum(v>0 for v in changes)
                stats[k]=dict(pct=pct,direction=direction,slow=count,warning=count>=17)
    return output


def display(data):
    result=summarize(data)
    for key in NEW:
        for ref in OLD+(("F16",) if key=="W16" else ()):
            entries=[r[key][ref] for r in result.values()]
            print(key,ref,dict(Counter(x["direction"] for x in entries)),sum(e["warning"] for e in entries))
        for group in parent.PARENTS:
            print(key,group,*[round(median(result[f"{group}/{task}/{n}"][key]["O"]["pct"]
                                            for n in prior.LENGTHS if n>=108),2) for task in parent.CASES])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=["build","time","report"])
    cli.add_argument("output",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--old",type=Path)
    cli.add_argument("--new",type=Path)
    args=cli.parse_args()
    directory=args.output.resolve()
    if args.stage=="build":
        prepare(directory,args.stock.resolve(),args.new.resolve(),args.old.resolve())
    elif args.stage=="time":
        display(measure(directory))
    else:
        display(json.loads(directory.read_bytes()))
