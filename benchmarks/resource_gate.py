"""Measure only complete resource-parent calls, including original miss and early-return behavior."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
from pathlib import Path
from statistics import median
from unittest.mock import patch
import json
import os
import subprocess

from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL,RELEASE,build
from verification import resource_gate as check
from verification.root_flow import require
from . import countdown as prior,ordered_scan as parent


PLAN=parent.HERE/"resource-gate-plan.zh-CN.md"
CERT=check.EVIDENCE/"resource-gate.json"
HISTORICAL=parent.HERE/"page-scan.json"
BASES=("O","R","W8","W16")
KEYS=BASES+check.NEW
ORDERS=tuple(v for j in range(len(KEYS)) for row in (KEYS[j:]+KEYS[:j],) for v in (row,row[::-1]))
LENGTHS=(*range(34),63,64,65,108,210,211,212,213,238,240,256,266,270,277,283,288,336,337)
HOT=(108,211,212,213,337)
CASES=tuple(f"resource/{shape}/{n}" for n in LENGTHS for shape in parent.CASES)
CPU=31


def hashes():
    return {str(p.relative_to(PLAN.parents[1])):build.digest(p.read_bytes()) for p in
            (Path(__file__),Path(parent.__file__),prior.RUNNER,PLAN,Path(check.__file__),
             CERT,HISTORICAL,*(check.EVIDENCE/f"page-scan-W{n}.json" for n in (8,16)))}


def driver(dry):
    text=prior.RUNNER.read_text()
    loop="for (int p = 0; p < 3; ++p)"
    require(text.count(loop)==1,"driver")
    text=text.replace(loop,"for (int p = 1; p < 2; ++p)")
    if dry:
        start=text.index("static uint64_t now(void) {")
        stop=text.index("\n}",start)+2
        text=text[:start]+"static uint64_t now(void) { static uint64_t t; return ++t; }"+text[stop:]
    return text


def observe(program,identity,*,dry):
    require(build.digest(program.read_bytes())==identity,"changed runner")
    output=subprocess.check_output([str(program.resolve())],timeout=120)
    records=[]
    times=[]
    for label,(p,d,n,iterations,value,calls,ns) in zip(CASES,parent.RECORD.iter_unpack(output),strict=True):
        require(p==1 and d<4 and label==f"resource/{parent.CASES[d]}/{n}" and
                iterations>0 and (ns==1 if dry else ns>1),"resource result",label)
        records.append([iterations,value,calls])
        times.append(ns)
    return records,times


def build_fixture(folder,sources,*,dry):
    folder.mkdir()
    (folder/prior.RUNNER.name).write_text(driver(dry))
    result={}
    samples=None
    for key in KEYS:
        if key in BASES:
            original=sources[key]
            parent_hash=RELEASE if key=="R" else check.expected(key)
            data=original.read_bytes()
            with patch.object(parent,"HERE",folder.resolve()):
                record=parent.link_checked(original,folder/key,LENGTHS,prior.WORK,data,parent_hash)
            path=folder/key/"parent"
            require(record["executable"]==build.digest(path.read_bytes()),"different baseline")
        else:
            base=check.source(key)
            prior_file=folder/base/"parent"
            old=prior_file.read_bytes()
            payload=check.block(key)
            subject=check.edited(old,payload)
            path=folder/key/"parent"
            path.parent.mkdir()
            path.write_bytes(subject)
            path.chmod(0o500)
            parent_hash=check.expected(key)
        program=path.read_bytes()
        elf=ELFFile(BytesIO(program))
        info=elf.get_section_by_name(".ord_resource")
        require(info["sh_addr"]==0xde1a70 and info["sh_flags"]==6,"lost resource parent")
        off,=elf.address_offsets(check.PAD,check.END-check.PAD)
        fragment=build.digest(program[off:off+check.END-check.PAD])
        executable=build.digest(program)
        result[key]=dict(parent=parent_hash,executable=executable,fragment=fragment,
                         runner=build.digest(elf.get_section_by_name(".runner").data()))
        if dry:
            actual,_=observe(path,executable,dry=True)
            if samples is None:
                samples=actual
            require(samples==actual,"changed answers",key)
    return result,samples


def validate(data):
    require(data["sources"]==hashes() and data["cpu"]==CPU and data["cases"]==list(CASES) and
            data["work"]==prior.WORK==512 and len(data["answers"])==len(CASES),"protocol")
    ancient=json.loads(HISTORICAL.read_bytes())
    observed=dict(zip(CASES,data["answers"],strict=True))
    common={q:v for q,v in zip(ancient["cases"],ancient["answers"],strict=True) if q.startswith("resource/")}
    require(len(common)==104 and all(observed[label]==vals for label,vals in common.items()),"old results")
    cert=json.loads(CERT.read_bytes())
    require(cert["stock"]==ORIGINAL and set(cert["fixtures"])==set(check.NEW),"certificate")
    for fields in ("dry","programs"):
        programs=data[fields]
        require(tuple(programs)==KEYS and len(set(p["runner"] for p in programs.values()))==1 and
                len(set(p["executable"] for p in programs.values()))==len(KEYS),"fixture identity")
        for key,record in programs.items():
            require(record["parent"]==(RELEASE if key=="R" else check.expected(key)),"parent")
            if key not in BASES:
                proof=cert["fixtures"][key]
                require(proof["scope"]=="fixture" and proof["fragment"]==record["fragment"]==build.digest(check.block(key))
                        and proof["native"]["resource"]==1728 and proof["mutation"]["answer"]["status"]=="sat" and
                        all(q["status"]=="unsat" for q in proof["symbolic"]["answers"].values()),
                        "incomplete proof",key)
    return data["answers"]


def prepare(folder,stock,products):
    sources={"O":stock,"R":parent.PRIVATE/"v9/stellaris",
             **{base:products/base/"stellaris" for base in ("W8","W16")}}
    folder.mkdir(mode=0o700)
    dry,values=build_fixture(folder/"dry",sources,dry=True)
    normal,_=build_fixture(folder/"real",sources,dry=False)
    data=dict(sources=hashes(),cpu=CPU,cases=list(CASES),answers=values,
              work=prior.WORK,dry=dry,programs=normal)
    validate(data)
    with (folder/"inputs.json").open("x") as f:
        print(json.dumps(data,indent=1),file=f)
    print(len(normal),"independent programs",len(values),"tasks",flush=True)


def measure(folder):
    data=json.loads((folder/"inputs.json").read_bytes())
    answers=validate(data)
    os.sched_setaffinity(0,{CPU})
    require(os.sched_getaffinity(0)=={CPU},"affinity")
    runs=data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as log:
        for i,order in enumerate(ORDERS):
            for k in order:
                args,ns=observe(folder/"real"/k/"parent",data["programs"][k]["executable"],dry=False)
                require(args==answers,"different outputs or callbacks",i,k)
                record=dict(group=i,key=k,times=ns)
                print(json.dumps(record,separators=(",",":")),file=log,flush=True)
                runs.append(record)
            print(i+1,len(runs),flush=True)
    summarize(data)
    with (folder/"result.json").open("x") as out:
        print(json.dumps(data,separators=(",",":")),file=out)


def direction(xs,ys,n):
    require(len(xs)==len(ys)==len(ORDERS),"trial count")
    diff=[x/y-1 for x,y in zip(xs,ys,strict=True)]
    m=median(diff)
    def spread(ts):
        return (max(ts)-min(ts))/median(ts)
    state="mixed"
    if abs(m)>max(spread(xs),spread(ys)):
        if max(diff)<0:
            state="faster"
        if min(diff)>0:
            state="slower"
    return dict(direction=state,median_pct=100*m,slow=sum(t>0 for t in diff),
                ns=median(xs)/n,maximum=max(xs)/n,spread=spread(xs),max_pct=100*max(diff))


def summarize(data):
    answers=validate(data)
    samples={k:[] for k in KEYS}
    for r,(idx,key) in zip(data["runs"],((i,k) for i,row in enumerate(ORDERS) for k in row),strict=True):
        require((r["group"],r["key"])==(idx,key) and len(r["times"])==len(CASES) and
                all(type(t) is int and t>1 for t in r["times"]),"incomplete trial")
        samples[key].append(r["times"])
    table={}
    for i,label in enumerate(CASES):
        values={k:[q[i] for q in samples[k]] for k in KEYS}
        table[label]={k:{b:direction(v,values[b],answers[i][0]) for b in BASES} for k,v in values.items()}
    return table


def display(data):
    table=summarize(data)
    output={}
    for f,subset in (("all",LENGTHS),("short",range(34)),("live_lengths",HOT)):
        labels=[q for q in CASES if int(q.split("/")[-1]) in subset]
        group=output[f]={}
        for k in check.NEW:
            for b in BASES:
                rows=[table[q][k][b] for q in labels]
                counts=Counter(v["direction"] for v in rows)
                group[k+"/"+b]={d:counts[d] for d in ("faster","slower","mixed")}
                group[k+"/"+b]["warnings"]=sum(v["slow"]>=24 for v in rows)
    return output


if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    p.add_argument("action",choices=("prepare","time","report"))
    p.add_argument("path",type=Path)
    p.add_argument("--original",type=Path)
    p.add_argument("--parents",type=Path)
    args=p.parse_args()
    if args.action=="prepare":
        prepare(args.path,args.original,args.parents)
    elif args.action=="time":
        measure(args.path)
    else:
        print(json.dumps(display(json.loads(args.path.read_bytes())),indent=1))
