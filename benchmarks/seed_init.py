"""Same-address measurements of the initializer plans after structural rejection."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from elftools.elf.elffile import ELFFile
from verification.seed_init import BLOCKS,KEYS,ORIGINAL,chunks,compare,digest,require


HERE=Path(__file__).resolve().parent
RUNNER=HERE/"seed_init.cpp"
PLAN=HERE/"seed-init-plan.zh-CN.md"
ORDER=("OFD","DFO","FDO","ODF","DOF","FOD","OFD","DFO")
INPUTS=("one","zero","max","variable","alternating",
        "sparse","half","dense","sparse_random","half_random","dense_random")
CASES=tuple(f"{k}/{v}" for k in ("ctor","reset","direct","both") for v in INPUTS)+("successive",)
CALLS=512*2048


def ordered(index):
    names=list(CASES)
    if index!=255:
        start=11*(index//2)
        names=names[start:]+names[:start]
        if index%2:
            names.reverse()
    return names


def launch(folder,key,number):
    data=subprocess.check_output([folder/key,str(number)],cwd=folder,timeout=30,text=True)
    answers,ns={},{}
    for name,line in zip(ordered(number),data.splitlines(),strict=True):
        index,warm,full,t=map(int,line.split())
        require(name==CASES[index] and min(warm,full)>0 and (t>0)==(number!=255),"measurement",key)
        answers[name]=[warm,full]
        ns[name]=t
    return answers,ns


def files(folder):
    return {k:digest((folder/k).read_bytes()) for k in (*KEYS,"proof.json")}|{
        "runner":digest(RUNNER.read_bytes()),"plan":digest(PLAN.read_bytes())}


def prepare(stock,folder):
    raw=stock.read_bytes()
    require(not folder.exists(),"supply a fresh directory")
    proof=compare(raw)
    folder.mkdir(parents=True,mode=0o700)
    shared=set()
    answers=None
    for key in KEYS:
        pieces=chunks(raw,key)
        source=[]
        flags=[]
        for label,(start,end) in BLOCKS.items():
            name=f"{key}.{label}"
            section=".aya_"+label
            (folder/name).write_bytes(pieces[label])
            entry={"ctor":"original_init","word":"original_word","side":"seed_suffix"}[label]
            source.extend([f'.section {section},"ax",@progbits',f".global {entry}",entry+":",f'.incbin "{name}"'])
            if label=="ctor":
                source+=[".global original_set",".set original_set, original_init+0x30"]
            flags.append(f"-Wl,--section-start={section}={start:#x}")
        source.append('.section .note.GNU-stack,"",@progbits')
        (folder/(key+".S")).write_text("\n".join(source)+"\n")
        subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-no-pie",
                        "-Wl,--build-id=none",*flags,RUNNER,key+".S","-o",key],cwd=folder,check=True)
        elf=ELFFile(BytesIO((folder/key).read_bytes()))
        for label,(start,end) in BLOCKS.items():
            sec=elf.get_section_by_name(".aya_"+label)
            require(sec["sh_addr"]==start and sec.data_size==end-start and sec.data()==pieces[label] and
                    digest(sec.data())==proof["bytes"][key][label] and
                    any(p["p_type"]=="PT_LOAD" and p["p_flags"]==5 and p.section_in_segment(sec)
                        for p in elf.iter_segments()),"linked code",key,label)
        shared.add(digest(b"".join(s.data() for s in elf.iter_sections()
                                   if s["sh_flags"]&2 and not s.name.startswith(".aya_"))))
        actual,_=launch(folder,key,255)
        if answers is None:
            answers=actual
        require(actual==answers,"different answers",key)
    require(len(shared)==1,"different native runner")
    (folder/"proof.json").write_text(json.dumps(proof,indent=1,sort_keys=True)+"\n")
    preflight=dict(answers=answers,shared=shared.pop(),files=files(folder))
    (folder/"preflight.json").write_text(json.dumps(preflight,indent=1)+"\n")
    print("Verified",len(CASES),"inputs for each of",KEYS,preflight["shared"])


def measure(folder,cpu):
    before=json.loads((folder/"preflight.json").read_bytes())
    require(before["files"]==files(folder),"changed native input")
    os.sched_setaffinity(0,{cpu})
    require(os.sched_getaffinity(0)=={cpu},"CPU")
    machine=next(s.split(":",1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines()
                 if s.startswith("model name"))
    trials=[]
    with (folder/"runs.jsonl").open("x") as f:
        for i,order in enumerate(ORDER):
            for k in order:
                answers,times=launch(folder,k,i)
                row=dict(index=i,key=k,ns=times)
                f.write(json.dumps(row)+"\n")
                f.flush()
                require(answers==before["answers"],"changed answers")
                trials.append(row)
    require(before["files"]==files(folder),"changed during benchmark")
    report=before|dict(machine=machine,cpu=cpu,proof=json.loads((folder/"proof.json").read_bytes()),trials=trials)
    summary(report)
    with (folder/"results.json").open("x") as f:
        f.write(json.dumps(report,separators=(",",":")).replace('},{"index":','},\n{"index":')+"\n")
    return report


def summary(data):
    require(data["files"]["plan"]==digest(PLAN.read_bytes()) and data["files"]["runner"]==digest(RUNNER.read_bytes()),
            "unbound timing protocol")
    proof=data["proof"]
    require(data["files"]["proof.json"]==digest((json.dumps(proof,sort_keys=True,indent=1)+"\n").encode())
            and proof["original"]==ORIGINAL and proof["excluded"]["key"]=="C","proof binding")
    require(list(data["answers"])==list(CASES) and len(data["trials"])==24,"incomplete timing matrix")
    groups={name:{k:[] for k in KEYS} for name in CASES}
    for index,row in enumerate(data["trials"]):
        i,j=divmod(index,len(KEYS))
        k=ORDER[i][j]
        require(row["key"]==k and row["index"]==i and list(row["ns"])==ordered(i),"order")
        for name,t in row["ns"].items():
            require(type(t) is int and t>0,"invalid time")
            groups[name][k].append(t)
    results={}
    for name,values in groups.items():
        spread={k:100*(max(v)-min(v))/median(v) for k,v in values.items()}
        current=results[name]={}
        for k,v in values.items():
            changes=[100*(b/a-1) for a,b in zip(values["O"],v,strict=True)]
            change=median(changes)
            direction="mixed"
            if abs(change)>max(spread["O"],spread[k]):
                if max(changes)<0:
                    direction="faster"
                if min(changes)>0:
                    direction="slower"
            current[k]=dict(direction=direction,ns=median(v)/CALLS,pct=change,changes=changes,spread=spread[k])
    return results


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("build","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--cpu",type=int,default=31)
    args=cli.parse_args()
    folder=args.path.resolve()
    if args.stage=="build":
        prepare(args.stock,folder)
    else:
        result=measure(folder,args.cpu) if args.stage=="time" else json.loads(folder.read_bytes())
        scores=summary(result)
        for k in KEYS[1:]:
            print(k,dict(Counter(row[k]["direction"] for row in scores.values())))
        for name,row in scores.items():
            print(name,*(f"{k} {p['ns']:.3f} {p['pct']:+.2f}% {p['direction']}" for k,p in row.items()))
