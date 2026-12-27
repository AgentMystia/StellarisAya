"""Run the planned 16-bit lookup experiment in isolated application fixtures."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
from struct import Struct
import subprocess

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,RELEASE,V21B,build,flag_page
from verification.flag_page_layout import TARGETS,START,TAIL,HELPER
from verification.root_flow import require
from .ordered_scan import PRIVATE


HERE=Path(__file__).resolve().parent
PROOF=HERE.parent/"evidence/flag-page.json"
RUNNER=HERE/"flag_page.c"
PLAN=HERE/"flag-page-plan.zh-CN.md"
BASE={"O":ORIGINAL,"R":RELEASE,"C":V21B}
PRODUCTS=BASE|{k:TARGETS[k][1] for k in flag_page.VARIANTS}
KEYS=tuple(PRODUCTS)
ORDERS=tuple(order for i in range(len(KEYS)) for direct in (KEYS[i:]+KEYS[:i],)
             for order in (direct,direct[::-1]))
CPU,WORK,N=31,512,1024
LENGTHS=(0,1,2,3,4,7,8,9,14,15,16,17,31,32,33,38,54,60,63,64,65,128,256,337,1025)
OFFSETS=(0,14,4094)
SHAPES=("first","last","miss","mixed")
FIELDS=Struct("<6Q")
CASES=tuple((a,n,d) for n in LENGTHS for a in OFFSETS for d in range(4))
LABELS=tuple(f"{a}/{n}/{SHAPES[d]}" for a,n,d in CASES)


def expected(n,d):
    x=27144646^(n<<8)^d
    def draw():
        nonlocal x
        x^=(x<<13)&0xffffffff
        x^=x>>17
        x^=(x<<5)&0xffffffff
        return x
    total=0
    for _ in range(N):
        i=n
        if n:
            if d==0:
                i=0
            elif d==1:
                i=n-1
            elif d==3 and draw()&1:
                i=draw()%n
        total+=0 if i==n else (i&~255)|1
    return total


def ingredients():
    return {p.name:build.digest(p.read_bytes()) for p in
            (Path(__file__),PROOF,RUNNER,PLAN,flag_page.SOURCE)}


def link(folder,blob,k):
    """Only copy the selected offline product's bytes into its test workspace."""
    require(build.digest(blob)==PRODUCTS[k],"wrong image",k)
    folder.mkdir()
    elf=ELFFile(BytesIO(blob))
    slices={"predicate":(START,blob[START:TAIL+13]),
            "get_table":(0x2d95140,blob[0x2d95140:0x2d95150]),
            "game_pointer":(0x4acf698,bytes(8))}
    if k in TARGETS:
        size=TARGETS[k][0]
        slices["scan"]=HELPER,blob[HELPER:HELPER+size]
    elif k!="O":
        for key in ("sre","aya"):
            s=elf.get_section_by_name(".text."+key)
            require(s and s["sh_flags"]==6,"missing helper")
            slices[key]=(s["sh_addr"],s.data())
    assembly=[".text",".globl _start","_start:","call run","mov %eax,%edi",
              "mov $60,%eax","syscall","ud2"]
    phdrs=[]
    lines=[]
    for name,(a,code) in sorted(slices.items(),key=lambda pair:pair[1][0]):
        write=name=="game_pointer"
        (folder/(name+".bin")).write_bytes(code)
        flags="aw" if write else "ax"
        assembly.extend([f'.section .guest_{name},"{flags}",@progbits',
                         f".globl {name}",name+":",f'.incbin "{name}.bin"'])
        phdrs.append(f"seg_{name} PT_LOAD FLAGS({6 if write else 5});")
        lines.append(f".guest_{name} {a:#x} : {{ *(.guest_{name}) }} :seg_{name}")
    assembly.append('.section .note.GNU-stack,"",@progbits')
    layout=f"""
    ENTRY(_start)
    PHDRS {{ {' '.join(phdrs)} task PT_LOAD FLAGS(5); variables PT_LOAD FLAGS(6); }}
    SECTIONS {{
        {' '.join(lines)}
        .task 0x6000000 : {{ *(.text*) *(.rodata*) }} :task
        .vars 0x6100000 : {{ *(.data*) }} :variables
        .bss 0x6200000 : {{ *(.bss*) *(COMMON) }} :variables
        /DISCARD/ : {{ *(.comment) *(.eh_frame*) *(.note*) }}
    }}
    """
    (folder/"units.S").write_text("\n".join(assembly)+"\n")
    (folder/"layout.ld").write_text(layout)
    (folder/"cases.inc").write_text(f"#define WORK {WORK}\n"
        f"static const uint32_t lengths[]={{{','.join(map(str,LENGTHS))}}};\n"
        f"static const unsigned offsets[]={{{','.join(map(str,OFFSETS))}}};\n")
    def run(*cmd):
        subprocess.run(cmd,cwd=folder,check=True)

    run("gcc","-c","units.S","-o","units.o")
    stats=dict(image=PRODUCTS[k])
    for binary,dry in (("test",1),("trial",0)):
        run("gcc","-c","-ffreestanding","-fno-pic","-fno-builtin","-fno-stack-protector",
            "-fno-tree-loop-distribute-patterns","-Wall","-Wextra","-Werror","-O2","-I.",
            "-DCHECK_ONLY="+str(dry),RUNNER,"-o","main.o")
        run("ld","--build-id=none","-T","layout.ld","units.o","main.o","-o",binary)
        guest=(folder/binary).read_bytes()
        linked=ELFFile(BytesIO(guest))
        for name,(a,code) in slices.items():
            s=linked.get_section_by_name(".guest_"+name)
            require(s["sh_addr"]==a and s.data()==code and s["sh_flags"]==(3 if name=="game_pointer" else 6),
                    "different bytes at guest address",name)
            owner,=[seg for seg in linked.iter_segments() if seg["p_vaddr"]<=a and
                    a+len(code)<=seg["p_vaddr"]+seg["p_filesz"]]
            require(owner["p_flags"]==(6 if name=="game_pointer" else 5),"segment")
        stats[binary]=build.digest(guest)
        stats[binary+"_driver"]=build.digest(linked.get_section_by_name(".task").data())
    return stats


def collect(path,identity,answers,dry):
    require(build.digest(path.read_bytes())==identity,"different runner")
    result=subprocess.check_output([str(path)],timeout=120)
    samples=[]
    for i,(row,key) in enumerate(zip(FIELDS.iter_unpack(result),CASES,strict=True)):
        require(row[:3]==key and row[3]==answers[i] and row[4]==N*(1 if dry else WORK) and
                bool(row[5])!=dry,"query result or workload",i)
        samples.append(row[5])
    return samples


def check_profile(stats):
    require(stats["sources"]==ingredients() and stats["lengths"]==list(LENGTHS) and
            stats["offsets"]==list(OFFSETS) and stats["shapes"]==list(SHAPES) and
            stats["cpu"]==CPU and stats["queries"]==N*WORK,"procedure")
    rows=stats["programs"]
    require(tuple(rows)==KEYS and {k:p["image"] for k,p in rows.items()}==PRODUCTS,"wrong products")
    for name in ("test","trial"):
        require(len({p[name] for p in rows.values()})==len(PRODUCTS) and
                len({p[name+"_driver"] for p in rows.values()})==1,"fixture checks")
    answers=stats["answers"]
    require(answers==[expected(n,d) for _,n,d in CASES],"wrong expected answers")
    return answers


def prepare(folder,stock,products):
    proof=json.loads(PROOF.read_bytes())
    require(proof["original"]==ORIGINAL and set(proof["products"])==set(TARGETS),"word scan evidence")
    folder.mkdir(mode=0o700)
    paths=dict(O=stock,R=PRIVATE/"v9/stellaris",C=PRIVATE/"v21b/stellaris")
    paths.update({k:products/k/"stellaris" for k in flag_page.VARIANTS})
    answers=[expected(n,d) for _,n,d in CASES]
    rows={}
    for k,path in paths.items():
        if k in TARGETS:
            record=proof["products"][k]
            require(record["target"]["image"]==PRODUCTS[k] and
                    all(x["status"]=="unsat" for x in record["path"]["queries"].values()) and
                    record["parent_calls"]==proof["reference"],"incomplete proof")
        rows[k]=link(folder/k,path.read_bytes(),k)
        collect(folder/k/"test",rows[k]["test"],answers,True)
        print(k,rows[k]["trial"][:12],len(answers),flush=True)
    profile=dict(sources=ingredients(),cpu=CPU,queries=WORK*N,lengths=list(LENGTHS),offsets=list(OFFSETS),
                 shapes=list(SHAPES),answers=answers,programs=rows)
    check_profile(profile)
    with (folder/"inputs.json").open("x") as out:
        print(json.dumps(profile,indent=1),file=out)


def time_trials(folder):
    data=json.loads((folder/"inputs.json").read_bytes())
    answers=check_profile(data)
    os.sched_setaffinity(0,{CPU})
    records=data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as file:
        for index,order in enumerate(ORDERS):
            for key in order:
                probe=folder/key/"trial"
                times=collect(probe,data["programs"][key]["trial"],answers,False)
                item=dict(key=key,group=index,times=times)
                print(json.dumps(item,separators=(",",":")),file=file,flush=True)
                records.append(item)
            print(index+1,len(records),flush=True)
    summarize(data)
    with (folder/"result.json").open("x") as out:
        print(json.dumps(data,separators=(",",":")),file=out)


def compare(test,controls):
    ratios=[c/b-1 for c,b in zip(test,controls,strict=True)]
    def spread(ts):
        return (max(ts)-min(ts))/median(ts)
    threshold=max(spread(test),spread(controls))
    slow=sum(x>0 for x in ratios)
    fast=sum(x<0 for x in ratios)
    middle=median(ratios)
    direction="mixed"
    if abs(middle)>threshold:
        if fast==len(ORDERS):
            direction="faster"
        if slow==len(ORDERS):
            direction="slower"
    return dict(direction=direction,change=middle,worst=max(ratios),slow=slow,fast=fast,range_limit=threshold,
                raw_ns=median(test)/(N*WORK),max_ns=max(test)/(N*WORK),spread=spread(test))


def summarize(data):
    check_profile(data)
    columns={k:[] for k in KEYS}
    expected_order=((j,k) for j,order in enumerate(ORDERS) for k in order)
    for row,(group,k) in zip(data["runs"],expected_order,strict=True):
        require(row["key"]==k and row["group"]==group,"process order")
        times=row["times"]
        require(len(times)==len(CASES) and all(type(t) is int and t>0 for t in times),"timing")
        columns[k].append(times)
    return {label:{k:{b:compare([r[j] for r in columns[k]],[r[j] for r in columns[b]]) for b in BASE}
                   for k in TARGETS} for j,label in enumerate(LABELS)}


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("mode",choices=("prepare","time","report"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--original",type=Path)
    cli.add_argument("--products",type=Path)
    opts=cli.parse_args()
    if opts.mode=="prepare":
        prepare(opts.folder,opts.original,opts.products)
    elif opts.mode=="time":
        time_trials(opts.folder)
    else:
        report=summarize(json.loads((opts.folder/"result.json").read_bytes()))
        for key in flag_page.VARIANTS:
            for base in BASE:
                series=[r[key][base] for r in report.values()]
                print(key,base,dict(Counter(x["direction"] for x in series)),sum(x["slow"]>=11 for x in series))
