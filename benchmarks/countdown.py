"""Nine separate binaries, including both historical controls and the original."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
from statistics import median
import json
import os
from unittest.mock import patch

from patcher import ORIGINAL,RELEASE,V21B,build
from patcher.countdown import VARIANTS,SOURCE
from verification import countdown as checks
from verification.root_flow import require
from . import ordered_scan as parent

BASES={"O":ORIGINAL,"R":RELEASE,"C":V21B}
VERSIONS=(*BASES,*VARIANTS)
ORDERS=tuple(order for i in range(len(VERSIONS)) for k in (VERSIONS[i:]+VERSIONS[:i],)
             for order in (k,k[::-1]))
LENGTHS=(0,1,2,4,7,8,9,15,16,17,31,108,210,211,212,213,238,240,256,266,270,277,283,288,336,337)
CASES=tuple(f"{p}/{s}/{n}" for p in parent.PARENTS for s in parent.CASES for n in LENGTHS)
WORK=512
RUNNER=parent.HERE/"ordered_scan.c"
PLAN=parent.HERE/"countdown-plan.zh-CN.md"


def sources():
    paths=(SOURCE,Path(checks.__file__),Path(__file__),RUNNER,Path(parent.__file__),PLAN)
    return {str(x.resolve().relative_to(PLAN.parents[1])):build.digest(x.read_bytes()) for x in paths}


def ordered(row):
    require(row.keys()==set(CASES),"missing measurements")
    return [row[k][:3] for k in CASES],[row[k][3] for k in CASES]


def prepare(stock,images,output):
    require(not output.exists(),"fresh output required")
    output.mkdir(mode=0o700,parents=True)
    dry=output/"check"
    dry.mkdir()
    # Keep native calls, table guards and return checks, replacing the clock
    # with two consecutive integers for the untimed correctness run.
    source=RUNNER.read_text()
    left=source.index("static uint64_t now(void) {")
    right=source.index("\n}",left)+2
    (dry/RUNNER.name).write_text(source[:left]+
        "static uint64_t now(void) { static uint64_t t; return ++t; }"+source[right:])
    controls={"O":stock,"R":parent.PRIVATE/"v9/stellaris","C":parent.PRIVATE/"v21b/stellaris"}
    report=dict(sources=sources(),programs={},cases=CASES,work=WORK)
    original=stock.read_bytes()
    require(build.digest(original)==ORIGINAL,"original game identity")
    for key in VERSIONS:
        if key in controls:
            path=controls[key]
            image=path.read_bytes()
            expected=BASES[key]
            detail=None
        else:
            path=images/key/"stellaris"
            image=path.read_bytes()
            proof=(images/key/"countdown.json").read_bytes()
            current=checks.verify(original,image,key)
            require(json.loads(proof)==json.loads(json.dumps(current)),"changed proof",key)
            expected=current["candidate"]
            detail=dict(digest=build.digest(proof),reads=current["boundaries"],
                        publications=current["publications"],
                        bodies={k:dict(bytes=v["bytes"],address=v["body"],
                                       tests=len(v["candidate"]["answers"]))
                                for k,v in current["sites"].items()})
        require(build.digest(image)==expected,"changed fixture input")
        with patch.object(parent,"HERE",dry):
            parent.link_checked(path,dry/key,LENGTHS,WORK,image,expected)
        values,elapsed=ordered(parent.sample(dry/key/"parent",LENGTHS))
        require(set(elapsed)=={1} and report.setdefault("answers",values)==values,"untimed validation",key)
        timed=parent.link_checked(path,output/key,LENGTHS,WORK,image,expected)
        report["programs"][key]=timed|dict(verified=detail)
        print(key,expected,flush=True)
    with (output/"preflight.json").open("x") as f:
        f.write(json.dumps(report)+"\n")


def verify(data):
    require(data["sources"]==sources() and tuple(data["cases"])==CASES and data["work"]==WORK,
            "protocol")
    programs=data["programs"]
    require(tuple(programs)==VERSIONS and len({v["executable"] for v in programs.values()})==9,
            "missing images")
    for key,digest in BASES.items():
        require(programs[key]["image"]==digest,"wrong control")
    for key in VARIANTS:
        info=programs[key]["verified"]
        require(set(info["bodies"])==set(checks.SITES) and
                all(row["tests"]==int(key[1:])+2 for row in info["bodies"].values()),
                "unverified lookup")
    require(len(data["answers"])==len(CASES) and
            all(item[0]>0 and item[1]>=0 and item[2]>=0 for item in data["answers"]),"missing answers")


def measure(output,cpu):
    data=json.loads((output/"preflight.json").read_bytes())
    verify(data)
    os.sched_setaffinity(0,{cpu})
    require(os.sched_getaffinity(0)=={cpu},"affinity")
    data["cpu"]=cpu
    data["machine"]=next(s.split(":",1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                         if s.startswith("model name"))
    data["runs"]=[]
    with (output/"runs.jsonl").open("x") as f:
        for i,order in enumerate(ORDERS):
            for key in order:
                program=output/key/"parent"
                require(build.digest(program.read_bytes())==data["programs"][key]["executable"],"changed binary")
                answers,times=ordered(parent.sample(program,LENGTHS))
                row=dict(k=i,key=key,ns=times)
                f.write(json.dumps(row)+"\n")
                f.flush()
                require(answers==data["answers"],"changed answer or call count",key,i)
                data["runs"].append(row)
    with (output/"result.json").open("x") as f:
        f.write(json.dumps(data,separators=(",",":")).replace('},{"k":','},\n{"k":')+"\n")
    return data


def summarize(data):
    verify(data)
    require(len(data["runs"])==len(ORDERS)*len(VERSIONS),"partial comparison")
    rows={k:[] for k in VERSIONS}
    for j,r in enumerate(data["runs"]):
        i,k=divmod(j,len(VERSIONS))
        key=ORDERS[i][k]
        require(r["k"]==i and r["key"]==key and len(r["ns"])==len(CASES)
                and all(type(t) is int and t>0 for t in r["ns"]),"changed run")
        rows[key].append(r["ns"])
    results={}
    for i,case in enumerate(CASES):
        values={k:[r[i] for r in rs] for k,rs in rows.items()}
        spread={k:100*(max(v)-min(v))/median(v) for k,v in values.items()}
        calls=data["answers"][i][0]
        current=results[case]={}
        for k,v in values.items():
            obj=current[k]=dict(ns=median(v)/calls,worst=max(v)/calls,spread=spread[k])
            for base in BASES:
                ratios=[100*(x/y-1) for x,y in zip(v,values[base],strict=True)]
                pct=median(ratios)
                slower=sum(x>0 for x in ratios)
                direction="mixed"
                if abs(pct)>max(spread[k],spread[base]):
                    if max(ratios)<0:
                        direction="faster"
                    if min(ratios)>0:
                        direction="slower"
                obj[base]=dict(pct=pct,slow=slower,warning=slower>=17,direction=direction)
    return results


def report(data):
    result=summarize(data)
    for k in VARIANTS:
        for base in BASES:
            rows=[r[k][base] for r in result.values()]
            print(k,base,dict(Counter(r["direction"] for r in rows)),sum(r["warning"] for r in rows))
        for p in parent.PARENTS:
            print(k,p,*[round(median(result[f"{p}/{d}/{n}"][k]["C"]["pct"]
                                    for n in LENGTHS if n>=108),2) for d in parent.CASES])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("build","time","report"))
    cli.add_argument("output",type=Path)
    cli.add_argument("--images",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--cpu",type=int,default=31)
    args=cli.parse_args()
    folder=args.output.resolve()
    if args.stage=="build":
        prepare(args.stock.resolve(),args.images.resolve(),folder)
    elif args.stage=="time":
        report(measure(folder,args.cpu))
    else:
        report(json.loads(folder.read_bytes()))
