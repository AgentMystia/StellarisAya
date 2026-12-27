"""Build same-address modifier fixtures. Timing is a separate explicit command."""
from argparse import ArgumentParser
from fractions import Fraction
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys

from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL, RELEASE, angle_product, build
from patcher.year_hot import SITES
from verification import blocks, page_scan_native as native
from verification.root_flow import require


SOURCE = Path(__file__).resolve().with_suffix(".cpp")
REGISTERS = "rax rbx rcx rdx rsi rdi rbp r8 r9 r10 r11 r12 r13 r14 r15".split()
KEY = 0xb471fad3
SIZES = (*range(68),80,118,206,1023,1024,1025)


def entries(name,b,p,e):
    base,key,cursor,end = blocks.ARG[name]
    return {r:{base:b,key:KEY,cursor:p,end:e}.get(r,i) for i,r in enumerate(REGISTERS,11)}


def fault_setup(name,address):
    lines = [f".global fault_{name}",f"fault_{name}:","mov [rip+expected_rsp],rsp",
             "push rcx","popfq","mov r13,rdi","mov r14,rsi","mov r15,rdx"]
    for reg,value in entries(name,"r13","r14","r15").items():
        lines.append(f"mov {reg},{value}")
    return lines+[f"jmp {address:#x}"]


def fixture(path,folder,expected):
    """Extract complete functions and keep each internal relative address."""
    folder.mkdir(mode=0o700)
    data = path.read_bytes()
    require(build.digest(data)==expected,"image changed before extraction")
    source = ELFFile(BytesIO(data))
    base,sep,_ = native.SOURCE.read_text().partition("int main()")
    require(sep and "static void exercise(" in base,"signal harness changed")
    (folder/"driver.cpp").write_text(base+SOURCE.read_text())
    sections = []
    code = [".intel_syntax noprefix",".text"]
    regions = {}
    for name,(_,head,_,_,_) in SITES.items():
        code.extend(fault_setup(name,head))
    def place(tag,address,length,label=None,*,write=False,offset=None):
        page = address&-4096
        sections.append(f"-Wl,--section-start=.year_{tag}={page:#x}")
        flags = "aw" if write else "ax"
        code.extend([f'.section .year_{tag},"{flags}",@progbits',f".org {address-page},0"])
        if label:
            code.extend([f".global {label}",label+":"])
        if write:
            code.append(f".zero {length}")
        else:
            pos = address if offset is None else offset
            require(0<=pos<pos+length<=len(data),"invalid extraction range")
            regions[address] = data[pos:pos+length]
            code.append(f'.incbin "{path.resolve()}",{pos},{length}')
    place("empty",0xa25c40,8)
    place("keys",0xa2b210,0xa2b3a9-0xa2b210)
    place("pair",0xa37c90,0xa383a6-0xa37c90,"merge")
    place("ship",0x1ca2ae0,0x1ca2c85-0x1ca2ae0,"ship")
    place("constant",0x382a000,4096)
    place("zero",0x3af75e0,8)
    sections.append("-Wl,--section-start=.year_virtual=0x4542000")
    code.extend(['.section .year_virtual,"a",@progbits',".org 0x638,0",".quad 0xa25c40"])
    place("definitions",0x47c7538,16,"definitions",write=True)
    for suffix in ("sre","aya"):
        section = source.get_section_by_name(".text."+suffix)
        if section:
            place(suffix,section["sh_addr"],section.data_size,offset=section["sh_offset"])
    code.append('.section .note.GNU-stack,"",@progbits')
    (folder/"parents.S").write_text("\n".join(code)+"\n")
    subprocess.run(["g++","-std=c++20","-O2","-fno-pie","-no-pie","-fno-stack-protector",
                    "-Wall","-Wextra","-Werror","-Wl,--build-id=none",
                    "-Wl,--section-start=.test_table=0x6110000",*sections,
                    "driver.cpp","parents.S","-o","parent"],cwd=folder,check=True)
    result = (folder/"parent").read_bytes()
    elf = ELFFile(BytesIO(result))
    for at,expected_code in regions.items():
        where, = elf.address_offsets(at,len(expected_code))
        require(result[where:where+len(expected_code)]==expected_code,"different parent",hex(at))
        maps = [s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and
                s["p_vaddr"]<=at and at+len(expected_code)<=s["p_vaddr"]+s["p_filesz"]]
        require(len(maps)==1 and maps[0]["p_flags"]==5,"unexpected parent permissions",hex(at))
    return dict(program=build.digest(result),image=expected,
                regions={hex(k):build.digest(v) for k,v in regions.items()})


def cases():
    for name in SITES:
        for size in SIZES:
            for tail in range(4):
                for q in (0,1<<32,native.MASK-3):
                    for flags in (0x202,0xad7):
                        yield name,size,tail,q,flags


def signals(path):
    packet = subprocess.check_output([path,"faults"],timeout=60)
    for row,(name,n,tail,q,flags) in zip(native.RECORD.iter_unpack(packet),cases(),strict=True):
        base = (native.END-4*n-tail-q)&native.MASK
        regs = entries(name,base,(q+4*n)&native.MASK,(q+4*(n+17))&native.MASK)
        require(row[:15]==tuple(regs.values()) and row[15]==SITES[name][1] and
                row[18]==14 and row[20:]==(native.END,2) and
                (n or (row[16]&0x8d5)==(flags&0x8d5)),"different fault site or register",
                name,n,tail,q)
    return packet


def outputs(path):
    data = subprocess.check_output([path],timeout=30)
    seen = {}
    for line in data.decode().splitlines():
        family,factor,size,mode,n,value,elapsed = line.split()
        key = family,factor,size,mode
        require(key not in seen and int(n)==32 and int(elapsed)==0,"invalid parent record")
        seen[key] = int(value)
    require(len(seen)==159,"incomplete parent record")
    return data


def timed(path,checks):
    raw = subprocess.check_output([path,"time"],timeout=60)
    values = {}
    for line,ref in zip(raw.decode().splitlines(),checks.decode().splitlines(),strict=True):
        family,factor,length,mix,count,total,elapsed = line.split()
        a,b,c,d,n,expected,_ = ref.split()
        key = "/".join((family,factor,length,mix))
        require((family,factor,length,mix)==(a,b,c,d) and key not in values and
                int(count)==131072 and int(total)*int(n)==int(count)*int(expected)
                and int(elapsed)>0,"measured result disagrees",key)
        values[key] = int(elapsed)
    return values


def paired(trial,reference):
    """Same-direction and spread check from the registered comparison plan."""
    require(len(trial)==len(reference)==8 and min((*trial,*reference))>0,"missing or invalid time")
    ratios = [Fraction(a-b,b) for a,b in zip(trial,reference,strict=True)]
    delta = median(ratios)
    def spread(v):
        return (max(v)-min(v))/median(map(Fraction,v))
    slow = sum(d>0 for d in ratios)
    fast = sum(d<0 for d in ratios)
    qualified = abs(delta)>max(spread(trial),spread(reference))
    direction = "faster" if qualified and fast==8 else "slower" if qualified and slow==8 else "mixed"
    return dict(change_pct=round(float(delta*100),5),slower=slow,faster=fast,direction=direction)


def measure(folder,cpu):
    """Eight predeclared process pairs. Keep every group and every slow observation."""
    roles = json.loads((folder/"year_hot_native.json").read_bytes())
    names = [k for k in ("O","M","R","Y8","Y16") if k in roles]
    require(set(names)==set(roles),"unknown role names")
    require(roles["O"]["image"]==ORIGINAL and 2<=len(names)<=5,"missing annual parent")
    programs = {k:folder/k/"parent" for k in names}
    checks = outputs(programs["O"])
    require(all(roles[k]["outputs"]==build.digest(checks) for k in names),"wrong work")
    os.sched_setaffinity(0,{cpu})
    with (folder/"year_hot_times.json").open("x") as dest:
        records = []
        for j in range(4):
            labels = names[j%len(names):]+names[:j%len(names)]
            for order in (labels,labels[::-1]):
                rows = {}
                for label in order:
                    exe = programs[label]
                    require(build.digest(exe.read_bytes())==roles[label]["program"],"different fixture",label)
                    rows[label] = timed(exe,checks)
                records.append(dict(order=order,ns=rows))
                print(len(records),order,flush=True)
        summary = {}
        for key in records[0]["ns"]["O"]:
            costs = {k:[r["ns"][k][key] for r in records] for k in names}
            summary[key] = {k:{b:paired(costs[k],costs[b]) for b in ("O","M","R") if b in names}
                            for k in names if k.startswith("Y")}
            baseline = "M" if "M" in costs else "O"
            print(key,baseline,round(median(costs[baseline])/131072,3),
                  *(f"{k} {r[baseline]['change_pct']:+.2f}% {r[baseline]['slower']}/8 slower"
                    for k,r in summary[key].items()))
        print(json.dumps(dict(roles=roles,cpu=cpu,work=131072,records=records,summary=summary),
                         sort_keys=True,indent=1),file=dest)


def validate(folder,inputs):
    reference = {}
    folder.mkdir(parents=True,mode=0o700)
    records = {}
    require(list(inputs)[0]=="O" and inputs["O"][1]==ORIGINAL,"missing original")
    for label,(path,identity) in inputs.items():
        here = folder/label
        stats = records[label] = fixture(path,here,identity)
        results = outputs(here/"parent")
        require(reference.setdefault("parents",results)==results,"parent output mismatch",label)
        stats.update(cases=len(results.splitlines()),outputs=build.digest(results))
        if identity!=RELEASE:
            packet = signals(here/"parent")
            require(reference.setdefault("signals",packet)==packet,"different native signal",label)
            stats.update(faults=len(packet)//native.RECORD.size,signals=build.digest(packet))
        print(label,stats["cases"],stats.get("faults"),stats["outputs"],flush=True)
    with (folder/"year_hot_native.json").open("x") as file:
        print(json.dumps(records,sort_keys=True,indent=1),file=file)
    return records


def cohort(folder,stock,candidates):
    """Build, prove and compare O, M, R, Y8, Y16. This never starts the timer."""
    from patcher.year_hot import construct
    from verification.year_hot import check
    folder.mkdir(mode=0o700,parents=True)
    path = candidates/"v28m/stellaris"
    v9 = candidates/"v9/stellaris"
    raw,m = stock.read_bytes(),path.read_bytes()
    require(build.digest(raw)==ORIGINAL and build.digest(m)==angle_product.PRODUCT and
            build.digest(v9.read_bytes())==RELEASE,"wrong input set")
    inputs = {"O":(stock,ORIGINAL),"M":(path,angle_product.PRODUCT),"R":(v9,RELEASE)}
    for width in (8,16):
        name = f"Y{width}"
        out = folder/name
        new = construct(raw,out,width,motion=m)
        row = check(raw,new,width,motion=m)
        with (out/"year_hot.json").open("x") as file:
            print(json.dumps(row,sort_keys=True,indent=1),file=file)
        print(name,row["boundaries"],row["merge"],flush=True)
        inputs[name] = out/"stellaris",row["candidate"]
        del new
    del raw,m
    return validate(folder/"native",inputs)


def main():
    cli = ArgumentParser(description=__doc__)
    if sys.argv[1:2]==["time"]:
        cli.add_argument("folder",type=Path)
        cli.add_argument("--cpu",type=int,default=max(os.sched_getaffinity(0)))
        args = cli.parse_args(sys.argv[2:])
        return measure(args.folder.resolve(),args.cpu)
    if sys.argv[1:2]==["cohort"]:
        cli.add_argument("folder",type=Path)
        cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
        cli.add_argument("--candidates",type=Path,default=Path("../build/static-recompile/candidates"))
        args = cli.parse_args(sys.argv[2:])
        return cohort(args.folder.resolve(),args.stock.resolve(),args.candidates.resolve())
    cli.add_argument("original",type=Path)
    cli.add_argument("output",type=Path)
    cli.add_argument("variants",nargs="+",type=Path)
    cli.add_argument("--v9",type=Path)
    cli.add_argument("--motion",type=Path)
    args = cli.parse_args()
    inputs = dict(O=(args.original,ORIGINAL))
    if args.motion:
        inputs["M"] = args.motion,angle_product.PRODUCT
    if args.v9:
        inputs["R"] = args.v9,RELEASE
    for path in args.variants:
        require(path.name not in inputs and path.name not in ("",".",".."),"duplicate role")
        row = json.loads((path/"year_hot.json").read_bytes())
        require(row["original"]==ORIGINAL and set(row["sites"])==set(SITES),"wrong verification input")
        inputs[path.name] = path/"stellaris",row["candidate"]
    validate(args.output.resolve(),inputs)


if __name__=="__main__":
    main()
