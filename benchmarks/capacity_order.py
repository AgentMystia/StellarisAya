"""Matched, independently linked original, v9 and ordered capacity fragments."""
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
from patcher import RELEASE, build
from verification import capacity_order_audit as audit
from verification.root_flow import require
from . import ordered_scan, resource_signed


cap, probes = audit.cap, audit.cases
PLAN = Path(__file__).with_name("capacity-order-plan.zh-CN.md")
RESULT = PLAN.with_name("capacity-order.json")
SOURCE = Path(__file__).with_suffix(".cpp")
DEFAULT = Path("../build/aya-equivalence/capacity-order")
HOT = (210,238,240,256,266,270,277,283,288,336,337)
LENGTHS = (0,1,2,4,7,8,15,16,17,30,31,32,33,63,64,65,108,*HOT)
TASKS = [(k,n,d) for k in cap.SITES for n in LENGTHS for d in range(4 if n else 1)]
KEYS = ("O","R","C8","C16")
ORDERS = tuple(o for i in range(4) for r in (KEYS[i:]+KEYS[:i],) for o in (r,r[::-1]))*2
RECORD = Struct("<6Q")


def hashes():
    files = (Path(__file__),SOURCE,PLAN,audit.CERT,Path(resource_signed.__file__))
    return {str(p.relative_to(audit.ROOT)):build.digest(p.read_bytes()) for p in files}


def code(page):
    # Each return stub is outside the timing fragment. It reports byte offset + 4,
    # or zero on exhaustion. Saved registers differ by caller.
    asm = []
    stubs = {}
    for name,s in cap.SITES.items():
        entry, owner = probes.START[name]
        pushes,pops = {"dd":(["push r15","push r12"],"415c 415f"),"de":(["push rbp"],"5d"),
                      "last":(["push rbx"],"5b")}[name]
        asm.extend([f".globl query_{name}",f"query_{name}:",*pushes])
        if owner!="rdi":
            asm.append(f"mov {owner},rdi")
        asm.append(f"jmp {entry:#x}")
        result = "8d4704" if s.cur=="rdi" else "8d4204"
        stubs[s.hit] = bytes.fromhex(result+pops+"c3")
        for pc in (probes.EMPTY[name],cap.JOIN_DE if name=="de" else s.miss):
            stubs[pc] = bytes.fromhex("31c0"+pops+"c3")
    out = bytearray(page)
    for addr,payload in stubs.items():
        i = addr-cap.ORIGIN
        out[i:i+len(payload)] = payload
    return bytes(out),asm


def inspect(path):
    raw = path.read_bytes()
    image = ELFFile(BytesIO(raw))
    return dict(program=build.digest(raw),runner=build.digest(image.get_section_by_name(".text").data()),
                constants=build.digest(image.get_section_by_name(".rodata").data()))


def observe(path,identity,*,dry):
    require(build.digest(path.read_bytes())==identity,"different executable")
    output = subprocess.check_output([path.resolve()],cwd=path.parent,timeout=30)
    answers,times = [],[]
    for (name,n,d),(site,size,dist,count,total,ns) in zip(TASKS,RECORD.iter_unpack(output),strict=True):
        require((list(cap.SITES)[site],size,dist)==(name,n,d) and count==(131072 if n<=33 else 65536 if n<=108 else 32768)
                and (ns==1 if dry else ns>1),"unknown task")
        require(d==3 or total==count*(0 if not d else 4 if d==1 else 4*n),"bad result")
        answers.append([count,total])
        times.append(ns)
    return answers,times


def validate(data):
    cert = json.loads(audit.CERT.read_bytes())
    require(data["sources"]==hashes() and cert["sources"]==audit.sources() and data["cpu"]==31
            and cert["original"]==cap.ORIGINAL and data["release"]==RELEASE and len(data["answers"])==len(TASKS)==327
            and data["tasks"]==[list(t) for t in TASKS],"missing evidence")
    for label in KEYS[2:]:
        record = cert["variants"][label]
        require(data["pieces"][label]==record["pieces"] and record["signals"]==cert["native"]["output"]
                and cert["native"]["count"]==5184 and len(record["mutants"])==3,"unknown helper")
    for mode in ("dry","trial"):
        items = data[mode]
        require(tuple(items)==KEYS and len({i["program"] for i in items.values()})==4
                and len({(i["runner"],i["constants"]) for i in items.values()})==1,"different runner")
    return data["answers"]


def prepare(folder):
    folder.mkdir(mode=0o700)
    stock = audit.ORIGINAL.read_bytes()
    release = (ordered_scan.PRIVATE/"v9/stellaris").read_bytes()
    require(build.digest(release)==RELEASE,"unrecognized v9")
    elf = ELFFile(BytesIO(release))
    extra = [(s["sh_addr"],s.data()) for name in (".text.sre",".text.aya")
             if (s:=elf.get_section_by_name(name))]
    require(extra,"missing v9 helpers")
    updated = cap.page(stock,cap.changes(stock))
    info = dict(sources=hashes(),release=RELEASE,cpu=31,tasks=[list(t) for t in TASKS],pieces={},dry={},trial={})
    for label in KEYS:
        target = folder/label
        target.mkdir()
        parts = cap.assemble(target,int(label[1:])) if label.startswith("C") else {}
        page = updated if parts else cap.page(release if label=="R" else stock,{})
        info["pieces"][label] = audit.identity(page,parts)
        segment,asm = code(page)
        for mode in ("dry","trial"):
            driver = ("#define DRY\n" if mode=="dry" else "")+SOURCE.read_text()
            path = audit.native.link(target/mode,segment,parts,asm,driver,extra=extra if label=="R" else ())
            record = info[mode][label] = inspect(path)
            if mode=="dry":
                answers,_ = observe(path,record["program"],dry=True)
                require(info.setdefault("answers",answers)==answers,"different answer",label)
    validate(info)
    (folder/"inputs.json").write_text(json.dumps(info,indent=1)+"\n")
    return info


def results(data):
    answers = validate(data)
    runs = {label:[] for label in KEYS}
    expected = ((i,k) for i,order in enumerate(ORDERS) for k in order)
    for row,(i,k) in zip(data["runs"],expected,strict=True):
        require((row["group"],row["key"])==(i,k) and len(row["times"])==len(answers)
                and all(type(t) is int and t>1 for t in row["times"]),"wrong process")
        runs[k].append(row["times"])
    return {task:{k:resource_signed.compare([r[i] for r in runs[k]],[r[i] for r in runs["O"]],answers[i][0])
                  for k in KEYS[1:]} for i,task in enumerate(TASKS)}


def report(data):
    rows = results(data)
    for site in cap.SITES:
        for label in KEYS[1:]:
            tasks = {(n,d):r[label] for (s,n,d),r in rows.items() if s==site}
            hot = [tasks[n,0] for n in HOT]
            warnings = {k:round(r["median_pct"],2) for k,r in tasks.items() if r["slow"]>=15}
            clear = sum(r["direction"]=="faster" for r in hot)
            print(site,label,"hot misses",clear,round(median(r["median_pct"] for r in hot),3),
                  "337",round(tasks[337,0]["median_pct"],3),"warnings",len(warnings),
                  Counter(r["direction"] for r in tasks.values()),"eligible",clear==len(HOT) and not warnings)
            print(warnings)


def measure(folder):
    base = folder/"1"
    header = (base/"inputs.json").read_bytes()
    require(header==(folder/"2/inputs.json").read_bytes(),"different preparations")
    data = json.loads(header)
    expected = validate(data)
    for k in KEYS:
        for mode in ("dry","trial"):
            a,b = [folder/i/k/mode/"check" for i in ("1","2")]
            require(not a.samefile(b) and a.read_bytes()==b.read_bytes() and inspect(a)==data[mode][k],"different binary")
    os.sched_setaffinity(0,{31})
    require(os.sched_getaffinity(0)=={31},"affinity")
    data["runs"] = []
    with (folder/"processes.jsonl").open("x") as log:
        for i,order in enumerate(ORDERS):
            for k in order:
                actual,times = observe(base/k/"trial/check",data["trial"][k]["program"],dry=False)
                require(expected==actual,"different output")
                row = dict(group=i,key=k,times=times)
                data["runs"].append(row)
                print(json.dumps(row,separators=(",",":")),file=log,flush=True)
            print(i+1,len(data["runs"]),flush=True)
    results(data)
    with (folder/"result.json").open("x") as out:
        print(json.dumps(data,separators=(",",":")),file=out)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("--folder",type=Path,default=DEFAULT)
    cli.add_argument("--results",type=Path,default=RESULT)
    args = cli.parse_args()
    if args.action=="prepare":
        args.folder.mkdir(mode=0o700)
        require(prepare(args.folder/"1")==prepare(args.folder/"2"),"different preparations")
        print(build.digest((args.folder/"1/inputs.json").read_bytes()))
    elif args.action=="time":
        measure(args.folder)
    else:
        report(json.loads(args.results.read_bytes()))
