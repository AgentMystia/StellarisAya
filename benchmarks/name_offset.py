"""Vary the stack position inside each process without changing the two measured lookup bodies."""
import json
import os
from argparse import ArgumentParser
from pathlib import Path
from statistics import median
import subprocess

from elftools.elf.elffile import ELFFile

from . import name_stream as base
from verification import name_entry_native as fixture,name_stream as verify
from verification.root_flow import require
from patcher import build


HERE=Path(__file__).resolve().parent
PLAN=HERE/"name-offset-plan.zh-CN.md"
SOURCE=Path(__file__).with_suffix(".cpp")
FILE=HERE/"name-offset.json"
ORDER=("OC","CO","OC","CO")
TASKS=(0,3,10)


def sources():
    return {p.name:build.digest(p.read_bytes()) for p in (PLAN,SOURCE,Path(__file__),verify.PROOF,base.FILE)}


def source():
    raw,tail=fixture.runner().split("int main(",1)
    require("lookup(owner.data(),0,13)" in tail,"old driver")
    raw=fixture.first.replace(raw,"uint32_t made, destroyed, queries;",
                              "uint32_t made, destroyed, queries, observed;")
    raw=fixture.first.replace(raw,"    ++queries;",r"""
    observed=unsigned((reinterpret_cast<uintptr_t>(p)-32)&4095);
    ++queries;""")
    return raw+SOURCE.read_text()


def match(meta):
    reference=base.info()["programs"]
    require(meta["sources"]==sources() and set(meta["programs"])==set("OC"),"program set")
    for key,row in meta["programs"].items():
        old=reference[key]
        require(all(row[n]==old[n] for n in ("image","code","gate","input")),"different parent")
        for name,digest in old["common"].items():
            if name not in (".text",".rodata") and not name.startswith(".data_adapter_"):
                require(row["common"][name]==digest,"different fixture")
    a,b=meta["programs"].values()
    require(a["common"]==b["common"] and a["executable"]!=b["executable"],"unequal fixture")


def adapters(path):
    """The five transfers to fixture functions follow the new test driver layout."""
    with path.open("rb") as f:
        elf=ELFFile(f)
        sym=elf.get_section_by_name(".symtab")
        for pc,name in fixture.parent.ADAPTERS.items():
            if pc==verify.GATE.PLT:
                continue
            loc,=sym.get_symbol_by_name(name)
            sec=elf.get_section_by_name(f".data_adapter_{pc:x}")
            raw=sec.data()
            require(sec["sh_addr"]==pc and len(raw)==5 and raw[0]==0xe9 and
                    pc+5+int.from_bytes(raw[1:],"little",signed=True)==loc["st_value"],"bad adapter")


def prepare(target,baseline,stock):
    target=target.resolve()
    base.validate(baseline,base.info())
    target.mkdir(mode=0o700)
    (target/"name_parent.cpp").write_text(source())
    raw=stock.read_bytes()
    _,image,manifest=verify.executable(baseline,"C")
    meta=dict(sources=sources(),programs={})
    for k,product in (("O",raw),("C",image)):
        meta["programs"][k]=fixture.full(target/k,raw,product,manifest,k)
        adapters(target/k/"parent")
    match(meta)
    (target/"inputs.json").write_text(json.dumps(meta,sort_keys=True,indent=1)+"\n")
    return meta


def sweep(data):
    match(data["inputs"])
    require(data["order"]==list(ORDER) and len(data["rows"])==8 and data["cpu"]==31,"run plan")
    values={t:{k:[] for k in "OC"} for t in TASKS}
    for ix,group in enumerate(data["rows"]):
        j,at=divmod(ix,2)
        role=ORDER[j][at]
        require((group["round"],group["role"])==(j,role),"wrong process")
        cols={t:[] for t in TASKS}
        for slot,row in zip(range(768),group["results"],strict=True):
            g,i=divmod(slot,256)
            t,offset,reps,total,made,ns=row
            expected=((0,173,121,41)[j]+i*(1,181,95,253)[j])%256*16
            require(t==TASKS[(j+g)%3] and offset==expected and reps==(8192 if t==10 else 128)
                    and total==fixture.RESULTS[t][0]*reps and made==fixture.RESULTS[t][1]*(reps+8)
                    and type(ns) is int and ns>0,"position or answer")
            cols[t].append((offset,ns/reps))
        for t,items in cols.items():
            series=[v for _,v in sorted(items)]
            require(len(series)==256 and len(set(x for x,_ in items))==256,"incomplete sweep")
            values[t][role].append(series)
    return values


def analyze(data):
    times=sweep(data)
    result={}
    for t,m in times.items():
        out=result[fixture.TASKS[t]]={}
        for role,rows in m.items():
            center=list(map(median,rows))
            relative=[[v/x for v in row] for x,row in zip(center,rows,strict=True)]
            slow=[{i*16 for i,y in enumerate(row) if y>1.1} for row in relative]
            fast=[{i*16 for i,y in enumerate(row) if y<0.9} for row in relative]
            discovery=slow[0]&slow[1]
            repeat=slow[2]&slow[3]
            kept=sorted(discovery&repeat)
            out[role]=dict(medians=center,maxima=list(map(max,rows)),
                           worst_offsets=[16*row.index(max(row)) for row in rows],
                           slow_counts=list(map(len,slow)),fast_counts=list(map(len,fast)),
                           training=sorted(discovery),held=sorted(repeat),both=kept,
                           false_positives=sorted(discovery-repeat),missed=sorted(repeat-discovery),
                           always_fast=sorted(set.intersection(*fast)),
                           flipped=sorted(set.union(*fast)&set.union(*slow)))
    return result


def validate(folder,meta):
    match(meta)
    require(json.loads((folder/"inputs.json").read_bytes())==meta,"moved trial")
    for k,v in meta["programs"].items():
        path=folder/k/"parent"
        require(build.digest(path.read_bytes())==v["executable"],"changed driver")
        adapters(path)
        fixture.check(folder/k,"parent")


def time(first,second):
    require(first!=second and __debug__ and not (first/"inputs.json").samefile(second/"inputs.json"),
            "independent builds")
    meta=json.loads((first/"inputs.json").read_bytes())
    for folder in (first,second):
        validate(folder,meta)
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"CPU")
    data=dict(inputs=meta,order=list(ORDER),cpu=31,rows=[])
    with (first/"offsets.jsonl").open("x") as f:
        for j,sequence in enumerate(ORDER):
            for k in sequence:
                results=subprocess.check_output([first/k/"parent",str(j)],text=True)
                row=dict(round=j,role=k,results=[list(map(int,line.split())) for line in results.splitlines()])
                data["rows"].append(row)
                print(json.dumps(row,separators=(",",":")),file=f,flush=True)
                print(j,k,len(row["results"]),flush=True)
    for folder in (first,second):
        validate(folder,meta)
    with (first/"times.json").open("x") as f:
        print(json.dumps(data,separators=(",",":")),file=f)
    return analyze(data)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("folder",type=Path,nargs="?")
    cli.add_argument("--baseline",type=Path)
    cli.add_argument("--other",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    args=cli.parse_args()
    if args.action=="prepare":
        prepare(args.folder,args.baseline,args.stock)
    else:
        if args.action=="time":
            output=time(args.folder,args.other)
        else:
            output=analyze(json.loads((args.folder or FILE).read_bytes()))
        print(json.dumps(output,indent=1))
