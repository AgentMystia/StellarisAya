"""Run balanced zero-fallthrough comparisons on the actual ordered country inputs."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path

from elftools.elf.elffile import ELFFile

from patcher import build
from verification import flag_parity as proof
from verification.root_flow import require
from . import flag_signed as previous
from .flag_signed import BASE,driver,stats


KEYS=(*BASE,*proof.CODE)
ORDERS=tuple(s for i in range(len(KEYS)) for row in (KEYS[i:]+KEYS[:i],) for s in (row,row[::-1]))
PLAN=previous.PLAN.with_name("flag-parity-plan.zh-CN.md")
CERT=previous.CERT.with_name("flag-parity.json")
CONTROL=previous.PLAN.with_name("flag-signed.json")


def inputs():
    refs={str(p.relative_to(PLAN.parents[1])):build.digest(p.read_bytes()) for p in
          (Path(__file__),Path(proof.__file__),CONTROL,PLAN,CERT,Path(previous.__file__))}
    history=json.loads(CONTROL.read_bytes())
    previous.validate(history)
    report=json.loads(CERT.read_bytes())
    require(report["parent"]==history["programs"]["Z8"]["parent"] and
            report["helper"]==history["programs"]["Z8"]["pieces"]["scan"],"different helper")
    return refs,history,report


def prepare(folder,source):
    refs,old,cert=inputs()
    manifest=json.loads((source/"inputs.json").read_bytes())
    require(manifest=={k:v for k,v in old.items() if k!="runs"},"previous inputs")
    folder.mkdir(mode=0o700)
    programs={}
    for k in KEYS:
        label=k if k in BASE else "Z8"
        (folder/k).mkdir()
        program=programs[k]={}
        for mode in ("test","trial"):
            raw=(source/label/mode).read_bytes()
            require(build.digest(raw)==old["programs"][label][mode],"changed reference")
            if k not in BASE:
                elf=ELFFile(BytesIO(raw))
                size=proof.END-proof.START
                base,=elf.address_offsets(proof.START,size)
                start=base+proof.SHORT-proof.START
                end=base+proof.MISS-proof.START
                require(end-start==9 and build.digest(raw[base:base+size])==
                        old["programs"][label]["pieces"]["predicate"],"reference position")
                changed=raw[:start]+proof.CODE[k]+proof.BRANCH+raw[end:]
                require(len(changed)==len(raw) and build.digest(changed[base:base+size])==
                        cert["variants"][k]["predicate"],"wrong fragment")
                raw=changed
            path=folder/k/mode
            with path.open("xb") as file:
                file.write(raw)
            path.chmod(0o500)
            program[mode]=build.digest(raw)
        driver.collect(folder/k/"test",program["test"],old["records"],True)
    data=dict(references=refs,cpu=old["cpu"],programs=programs,records=old["records"])
    validate(data)
    with (folder/"inputs.json").open("x") as f:
        print(json.dumps(data,indent=1),file=f)
    print(len(programs),len(data["records"]),build.digest((folder/"inputs.json").read_bytes()))


def validate(data):
    refs,old,cert=inputs()
    require(data["references"]==refs and data["cpu"]==old["cpu"]==31 and
            data["records"]==old["records"] and tuple(data["programs"])==KEYS,"changed procedure")
    for mode in ("test","trial"):
        programs=data["programs"]
        require(len({programs[k][mode] for k in KEYS})==len(KEYS),"duplicate runs")
        for k in BASE:
            require(programs[k][mode]==old["programs"][k][mode],"changed reference")
    for k in proof.CODE:
        record=cert["variants"][k]
        queries=record["proof"]["queries"]
        require(record["signals"]["output"]==cert["faults"]["output"] and
                cert["faults"]["count"]==10720 and queries["full_successors"]["status"]=="unsat" and
                queries["domain_needed"]["status"]=="sat","missing proof")
    return data["records"]


def results(data):
    cases=validate(data)
    measurements={k:[] for k in KEYS}
    for row,(i,k) in zip(data["runs"],((i,k) for i,path in enumerate(ORDERS) for k in path),strict=True):
        require((row["group"],row["key"])==(i,k) and len(row["times"])==len(cases) and
                all(type(n) is int and n>0 for n in row["times"]),"incomplete group")
        measurements[k].append(row["times"])
    out={}
    for j,case in enumerate(cases):
        samples={k:[t[j] for t in batches] for k,batches in measurements.items()}
        out[case["name"]]={k:{baseline:stats.compare(v,samples[baseline],case["total"])
                              for baseline in BASE} for k,v in samples.items()}
    return out


def summary(data):
    table=results(data)
    live={k:v for k,v in table.items() if k.startswith("live/")}
    controls=[v for k,v in table.items() if k.startswith("control/")]
    counts={}
    for k in proof.CODE:
        for baseline in BASE:
            distribution=Counter(r[k][baseline]["direction"] for r in controls)
            stats_for=counts[k+"/"+baseline]={name:distribution[name] for name in ("faster","slower","mixed")}
            stats_for["warnings"]=sum(r[k][baseline]["slow"]>=11 for r in controls)
    eligible={k:all(r[k]["O"]["direction"]=="faster" for r in live.values()) and
              not counts[k+"/O"]["warnings"] for k in proof.CODE}
    return dict(eligible=eligible,live=live,controls=counts)


def measure(first,second):
    content=(first/"inputs.json").read_bytes()
    require(first.resolve()!=second.resolve() and content==(second/"inputs.json").read_bytes(),
            "two equal preparations required")
    data=json.loads(content)
    records=validate(data)
    for k in KEYS:
        for mode in ("test","trial"):
            left,right=first/k/mode,second/k/mode
            require(not left.samefile(right) and left.read_bytes()==right.read_bytes() and
                    build.digest(left.read_bytes())==data["programs"][k][mode],"different binaries")
    os.sched_setaffinity(0,{data["cpu"]})
    require(os.sched_getaffinity(0)=={data["cpu"]},"unbound trial")
    data["runs"]=[]
    with (first/"processes.jsonl").open("x") as log:
        for i,order in enumerate(ORDERS):
            for k in order:
                times=driver.collect(first/k/"trial",data["programs"][k]["trial"],records,False)
                run=dict(group=i,key=k,times=times)
                data["runs"].append(run)
                print(json.dumps(run,separators=(",",":")),file=log,flush=True)
            print(i+1,len(data["runs"]),flush=True)
    summary(data)
    with (first/"result.json").open("x") as dst:
        print(json.dumps(data,separators=(",",":")),file=dst)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--from-signed",type=Path)
    cli.add_argument("--other",type=Path)
    args=cli.parse_args()
    if args.action=="prepare":
        if not args.from_signed:
            cli.error("need --from-signed")
        prepare(args.folder,args.from_signed)
    elif args.action=="time":
        if not args.other:
            cli.error("need --other")
        measure(args.folder,args.other)
    else:
        print(json.dumps(summary(json.loads(args.folder.read_bytes())),indent=1))
