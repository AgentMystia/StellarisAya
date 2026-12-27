"""Same-address comparison of four complete sorted pair searches."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from elftools.elf.elffile import ELFFile
from verification.pair_search import BEGIN,END,ID,LIMIT,FLAGS,ORIGINAL,experiment,require

HERE=Path(__file__).resolve().parent
PLAN=HERE/"pair-search-plan.zh-CN.md"
SOURCE=HERE/"pair_search.cpp"
LENGTHS=(0,1,2,3,4,7,8,15,16,31,32,64,128,256,512,1024,4096)
TASKS=[f"{k}/{n}" for k in ("first","last","miss","hit","mixed") for n in LENGTHS]
TASKS+=["early1","early2","negative","duplicates","lengths"]
ORDERS=("OGCM","MCGO","GCMO","OMCG","CMOG","GOMC","MOGC","CGOM")
PAIRS=("GO","CO","MO","CG","MG")
CALLS=65536


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


def files(folder):
    names=["proof.json",*FLAGS]
    names.extend(f"{key}.{suffix}" for key in FLAGS for suffix in ("parent","getters"))
    return {name:digest(folder/name) for name in names}|dict(plan=digest(PLAN),runner=digest(SOURCE))


def order(index):
    n=len(TASKS)
    if index==255:
        return list(range(n))
    positions=range(n-1,-1,-1) if index%2 else range(n)
    return [(index//2*19+p)%n for p in positions]


def launch(folder,key,index):
    text=subprocess.check_output([str(folder/key),str(index)],text=True,timeout=30)
    ns=[0]*len(TASKS)
    answers=[0]*len(TASKS)
    for j,line in zip(order(index),text.splitlines(),strict=True):
        task,first,second,total,elapsed=map(int,line.split())
        require(j==task and first==CALLS and second==(0 if TASKS[j]=="early1" else first),
                "different work or order",index,j)
        require(0<=total<=CALLS and (elapsed>0)==(index!=255),"invalid result or time")
        ns[j],answers[j]=elapsed,total
    return ns,answers


def link(folder):
    proof=json.loads((folder/"proof.json").read_bytes())
    require(proof["variants"]["O"]["image"]==ORIGINAL and set(proof["variants"])==set(FLAGS),"images")
    controls=set()
    baseline=None
    for key in FLAGS:
        asm=f"""
        .section .parent,"ax",@progbits
        .global pair_parent
        pair_parent:
        .incbin "{key}.parent"
        .section .getters,"ax",@progbits
        .incbin "{key}.getters"
        .section .note.GNU-stack,"",@progbits
        """
        (folder/(key+".S")).write_text(asm)
        subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-no-pie",
                        "-Wl,--build-id=none",f"-Wl,--section-start=.parent={BEGIN:#x}",
                        f"-Wl,--section-start=.getters={ID:#x}",SOURCE,key+".S","-o",key],
                       cwd=folder,check=True)
        elf=ELFFile(BytesIO((folder/key).read_bytes()))
        for suffix,start,stop in (("parent",BEGIN,END),("getters",ID,LIMIT)):
            section=elf.get_section_by_name("."+suffix)
            require(section["sh_addr"]==start and section.data_size==stop-start and
                    sha256(section.data()).hexdigest()==proof["variants"][key][suffix] and
                    any(p["p_type"]=="PT_LOAD" and p["p_flags"]==5 and p.section_in_segment(section)
                        for p in elf.iter_segments()),"changed parent or getter",key,suffix)
        stable=b"".join(s.data() for s in elf.iter_sections() if s["sh_flags"]&2 and s.name!=".parent")
        controls.add(sha256(stable).hexdigest())
        _,values=launch(folder,key,255)
        if baseline is None:
            baseline=values
        require(values==baseline,"changed results",key)
    require(len(controls)==1,"different native runners")
    meta=dict(files=files(folder),labels=TASKS,answers=baseline,common=controls.pop())
    with (folder/"meta.json").open("x") as f:
        json.dump(meta,f,indent=1)
    print("Verified",len(TASKS),"complete parent cases",meta["common"])


def measure(folder,cpu):
    meta=json.loads((folder/"meta.json").read_bytes())
    require(files(folder)==meta["files"],"changed plan or inputs")
    os.sched_setaffinity(0,{cpu})
    require(os.sched_getaffinity(0)=={cpu},"affinity")
    records=[]
    with (folder/"records.jsonl").open("x") as f:
        for i,sequence in enumerate(ORDERS):
            for key in sequence:
                ns,answers=launch(folder,key,i)
                record=dict(i=i,key=key,ns=ns)
                f.write(json.dumps(record)+"\n")
                f.flush()
                require(answers==meta["answers"],"timed answer",i,key)
                records.append(record)
    require(files(folder)==meta["files"],"changed fixture")
    data=meta|dict(cpu=cpu,records=records,calls=CALLS)
    scores(data)
    with (folder/"results.json").open("x") as f:
        f.write(json.dumps(data,separators=(",",":")).replace('},{"i":','},\n{"i":')+"\n")
    return data


def scores(data):
    require(data["files"]["plan"]==digest(PLAN) and data["files"]["runner"]==digest(SOURCE),
            "different plan or runner")
    require(data["labels"]==TASKS and data["calls"]==CALLS and len(data["answers"])==len(TASKS)
            and len(data["records"])==32,"task metadata")
    values={key:[] for key in FLAGS}
    for j,row in enumerate(data["records"]):
        i,k=divmod(j,4)
        key=row["key"]
        require((row["i"],key)==(i,ORDERS[i][k]) and len(row["ns"])==len(TASKS)
                and min(row["ns"])>0,"timing record",j)
        values[key].append(row["ns"])
    result={}
    for index,label in enumerate(TASKS):
        rows={key:[t[index]/CALLS for t in times] for key,times in values.items()}
        spread={k:100*(max(v)-min(v))/median(v) for k,v in rows.items()}
        item=result[label]=dict(spread=spread,ns={k:median(v) for k,v in rows.items()},
                                tail={k:max(v) for k,v in rows.items()})
        for trial,base in PAIRS:
            changes=[100*(b/a-1) for a,b in zip(rows[base],rows[trial],strict=True)]
            pct=median(changes)
            direction="mixed"
            if abs(pct)>max(spread[base],spread[trial]) and all(v*pct>0 for v in changes):
                direction="faster" if pct<0 else "slower"
            item[trial+base]=dict(changes=changes,pct=pct,direction=direction)
    return result


def report(data):
    results=scores(data)
    for name,r in results.items():
        print(f"{name:12}",*(f"{k} {v:.3f}" for k,v in r["ns"].items()),
              *(f"{k} {r[k]['pct']:+.2f}% {r[k]['direction']}" for k in PAIRS))
    for k in PAIRS:
        print(k,dict(Counter(r[k]["direction"] for r in results.values())))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("build","link","time","report","replay"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--cpu",type=int,default=31)
    args=cli.parse_args()
    folder=args.path.resolve()
    if args.stage=="build":
        experiment(args.stock.read_bytes(),folder)
        link(folder)
    elif args.stage=="link":
        link(folder)
    elif args.stage=="time":
        report(measure(folder,args.cpu))
    elif args.stage=="replay":
        results=json.loads((folder/"results.json").read_bytes())
        logs=[json.loads(line) for line in (folder/"records.jsonl").read_text().splitlines()]
        require(results["records"]==logs and results["files"]==files(folder),"changed local result")
        report(results)
    else:
        report(json.loads(folder.read_bytes()))
