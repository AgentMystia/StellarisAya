"""Exercise the unmodified scope suffix with synthetic method slots and index data."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from capstone.x86_const import X86_OP_MEM,X86_REG_RIP
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,build
from patcher.scope_guard import START,END,KEYS
from verification.scope_guard import DIS,TABLE,require,verify

ROOT=Path(__file__).resolve().parents[1]
PLAN=ROOT/"benchmarks/scope-guard-plan.zh-CN.md"
RUNNER=ROOT/"benchmarks/scope_guard.cpp"
TRUTH=ROOT/"evidence/scope-guard.json"
ORDER=tuple(r for k in range(6) for s in (KEYS[k:]+KEYS[:k],) for r in (s,s[::-1]))
TYPES=("one","two","four","eight","sixty_four","128","1024","4194304")
POINTERS=("cached_one","cached_last","cached_zero","lookup","generation","absent","bound","last")
EDGES=("tag_last","tag_one","tag_cached","special_last","special_one","special_cached",
       "zero","three","1023","1025","negative_min","all_bits")
MIXES=tuple(f"{kind}/{order}" for kind in ("id","object","type","all")
            for order in ("alternating","shuffled","grouped"))
NAMES=tuple(f"{t}/{p}" for t in TYPES for p in POINTERS)+EDGES+MIXES
CALLS=262144


def routes(stock):
    ins={i.address:i for i in DIS.disasm(stock[START:END],START)}
    def address(pc,operand):
        i=ins[pc]
        require(i.mnemonic==operand and i.operands[1].type==X86_OP_MEM and
                i.operands[1].mem.base==X86_REG_RIP and not i.operands[1].mem.index,
                "data slot",hex(pc))
        return i.address+i.size+i.operands[1].mem.disp
    databases=[address(pc,"mov") for pc in (0x16c1ff2,0x16c203d,0x16c2084,0x16c20c9,
                                             0x16c210e,0x16c249f,0x16c2622,0x16c1ecd)]
    fallbacks=[address(pc,"mov") for pc in (0x16c2028,0x16c2073,0x16c20b6,0x16c20fb,
                                             0x16c2140,0x16c24d5,0x16c2658,0x16c1f03)]
    root,other=(address(pc,"lea") for pc in (0x16c1f9f,0x16c1fb0))
    slots=sorted(set(databases+fallbacks+[root,other]))
    require(not set(databases)&set(fallbacks) and len(slots)==len(set(databases))+len(set(fallbacks))+2
            and all(x+8<=y for x,y in zip(slots,slots[1:])),"overlapping test globals")
    low=min(slots)&-4096
    high=(max(slots)+8+4095)&-4096
    require(0<high-low<1<<20,"fixture data")
    def array(items):
        return "{"+",".join(str(i-low) for i in items)+"}"
    header=(f"constexpr unsigned db_slots[]={array(databases)};\n"
            f"constexpr unsigned fallback_slots[]={array(fallbacks)};\n"
            f"constexpr unsigned root_slot={root-low}, id_slot={other-low};\n")
    return low,high,header


def sources():
    return {p.name:build.digest(p.read_bytes()) for p in (RUNNER,PLAN,TRUTH,Path(__file__))}


def order(round_index):
    if round_index==255:
        return NAMES
    pos=13*(round_index//2)
    shifted=NAMES[pos:]+NAMES[:pos]
    return shifted[::-1] if round_index%2 else shifted


def launch(folder,key,round_index):
    proc=subprocess.run([folder/key,str(round_index)],cwd=folder,timeout=36,capture_output=True,text=True)
    require(proc.returncode==0,"native check failed",key,proc.returncode,proc.stderr[:350])
    answers,times={},{}
    for expected,line in zip(order(round_index),proc.stdout.splitlines(),strict=True):
        i,answer,ns=map(int,line.split())
        require(0<=i<len(NAMES) and NAMES[i]==expected and answer>=0 and (ns>0)==(round_index!=255),
                "wrong slot/time",expected)
        answers[expected]=answer
        times[expected]=ns
    return answers,times


def prepare(source,folder):
    require(not folder.exists(),"use a fresh private directory")
    stock=source.read_bytes()
    proof,objects=verify(stock)
    require(json.loads(TRUTH.read_bytes())==json.loads(json.dumps(proof)),"changed scope proof")
    low,high,header=routes(stock)
    folder.mkdir(parents=True,mode=0o700)
    (folder/"slots.h").write_text(header)
    dispatch=stock[TABLE:TABLE+256]
    (folder/"dispatch").write_bytes(dispatch)
    reference=None
    identity={}
    shared=set()
    for key in KEYS:
        function=objects[key]
        (folder/(key+".body")).write_bytes(function)
        code=f""".section .predicate,"ax",@progbits
.global scope_call
scope_call:
.incbin "{key}.body"
.section .dispatch,"a",@progbits
.incbin "dispatch"
.section .scope_data,"aw",@nobits
.global scope_slots
scope_slots:
.zero {high-low}
.section .note.GNU-stack,"",@progbits
"""
        (folder/(key+".S")).write_text(code)
        flags=[f"-Wl,--section-start={name}={pos:#x}" for name,pos in
               ((".predicate",START),(".dispatch",TABLE),(".scope_data",low))]
        subprocess.run(["g++","-O2","-std=c++20","-Wall","-Wextra","-Werror","-no-pie",
                        "-Wl,--build-id=none","-I.",*flags,RUNNER,key+".S","-o",key],
                       check=True,cwd=folder)
        raw=(folder/key).read_bytes()
        image=ELFFile(BytesIO(raw))
        for name,start,payload in ((".predicate",START,function),(".dispatch",TABLE,dispatch)):
            seg=image.get_section_by_name(name)
            require(seg["sh_addr"]==start and seg.data()==payload,"not the proved program",key,name)
        data=image.get_section_by_name(".scope_data")
        require(data["sh_addr"]==low and data["sh_size"]==high-low and data["sh_type"]=="SHT_NOBITS",
                "test globals")
        masked=bytearray(raw)
        pos=image.get_section_by_name(".predicate")["sh_offset"]
        masked[pos:pos+len(function)]=objects["O"]
        shared.add(build.digest(masked))
        identity[key]=build.digest(raw)
        answers,_=launch(folder,key,255)
        if reference is None:
            reference=answers
        require(answers==reference,"different output",key)
    require(len(shared)==1,"different harness")
    receipt=dict(original=ORIGINAL,files=identity,sources=sources(),shared=shared.pop(),answers=reference,
                 table=build.digest(dispatch),slots=sha256(header.encode()).hexdigest())
    (folder/"preflight.json").write_text(json.dumps(receipt)+"\n")
    return receipt


def summary(data):
    require(data["original"]==ORIGINAL and data["sources"]==sources() and
            data["shared"]==data["files"]["O"] and tuple(data["files"])==KEYS and
            len(set(data["files"].values()))==len(KEYS),"changed scope trial")
    require(tuple(data["answers"])==NAMES and len(data["runs"])==len(ORDER)*len(KEYS),
            "incomplete scope measurements")
    samples={case:{key:[] for key in KEYS} for case in NAMES}
    for n,row in enumerate(data["runs"]):
        i,j=divmod(n,len(KEYS))
        key=ORDER[i][j]
        require(row["round"]==i and row["version"]==key and tuple(row["ns"])==order(i),
                "wrong trial order")
        for case,t in row["ns"].items():
            require(type(t) is int and t>0,"invalid sample")
            samples[case][key].append(t)
    table={}
    for case,times in samples.items():
        spread={k:100*(max(v)-min(v))/median(v) for k,v in times.items()}
        controls=times["O"]
        row=table[case]={}
        for k,values in times.items():
            changes=[100*(v/u-1) for u,v in zip(controls,values,strict=True)]
            change=median(changes)
            worse=sum(t>0 for t in changes)
            direction="mixed"
            if abs(change)>max(spread["O"],spread[k]):
                if min(changes)>0:
                    direction="slower"
                if max(changes)<0:
                    direction="faster"
            row[k]=dict(direction=direction,pct=change,changes=changes,slower=worse,warning=worse>=11,
                        typical_ns=median(values)/CALLS,worst_ns=max(values)/CALLS,spread=spread[k])
    return table


def measure(folder,cpu):
    prior=json.loads((folder/"preflight.json").read_bytes())
    def check():
        require(prior["files"]=={k:build.digest((folder/k).read_bytes()) for k in KEYS} and
                prior["sources"]==sources(),"timed files changed")
    check()
    os.sched_setaffinity(0,{cpu})
    require(os.sched_getaffinity(0)=={cpu},"expected affinity")
    machine=next(x.split(":",1)[1].strip() for x in Path("/proc/cpuinfo").read_text().splitlines()
                 if x.startswith("model name"))
    trials=[]
    with (folder/"runs.jsonl").open("x") as f:
        for i,row in enumerate(ORDER):
            for k in row:
                answers,times=launch(folder,k,i)
                one=dict(round=i,version=k,ns=times)
                f.write(json.dumps(one)+"\n")
                f.flush()
                require(answers==prior["answers"],"changed output",i,k)
                trials.append(one)
    check()
    result=prior|dict(machine=machine,cpu=cpu,runs=trials)
    summary(result)
    with (folder/"result.json").open("x") as f:
        f.write(json.dumps(result,separators=(",",":")).replace('},{"round":','},\n{"round":')+"\n")
    return result


def print_summary(data):
    table=summary(data)
    for key in KEYS[1:]:
        rows=[row[key] for row in table.values()]
        print(key,dict(Counter(r["direction"] for r in rows)),"warnings",sum(r["warning"] for r in rows))
    for name,row in table.items():
        print(name,*(f"{k} {v['typical_ns']:.3f} {v['worst_ns']:.3f} {v['pct']:+.2f}%"
                     f" {v['direction']} {v['slower']}" for k,v in row.items()))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("build","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--reference",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--cpu",type=int,default=31)
    args=cli.parse_args()
    path=args.path.resolve()
    if args.stage=="build":
        receipt=prepare(args.reference,path)
        print(len(receipt["answers"]),receipt["shared"])
    elif args.stage=="time":
        print_summary(measure(path,args.cpu))
    else:
        print_summary(json.loads(path.read_bytes()))
