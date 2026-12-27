"""Measure the complete 27144646 modifier copy including per-row insertions."""
from argparse import ArgumentParser
from collections import Counter
from fractions import Fraction
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,RELEASE,angle_product,build
from verification.root_flow import require


SOURCE=Path(__file__).with_suffix(".cpp")
PLAN=SOURCE.with_name("copy-parent-plan.zh-CN.md")
LABELS={"O":ORIGINAL,"M":angle_product.PRODUCT,"R":RELEASE}
ORDER=["OMR","RMO","MRO","ORM","ROM","MOR","MOR","ROM"]
SIZES=(0,1,4,7,8,16,47,118,203,206,337)
STYLES=("all","flag_zero","excluded_by_include","excluded_by_mask","mixed")
FACTORS=(100000,50000,200000,0)
JOBS=tuple((n,k,s) for s in FACTORS for n in SIZES for k in range(5 if n else 1))
MASK=(1<<64)-1
CPU=31
START=0xa2acb0
END=0xa2b555
TABLE=0x47c7538


def save(path,d):
    with path.open("x") as stream:
        print(json.dumps(d,sort_keys=True,indent=1),file=stream)


def inputs(i):
    n,k,scale=JOBS[i]
    out=[]
    for j in range(n):
        key=((j%127)*149+571)%1024
        accepted=k==0 or k==4 and (key*261+key//11)%4==1
        if accepted:
            value=(123498769+j*313)*scale//100000
            if not j%2:
                value=-value
            out.append((value,key,0x91300000+j))
    return out


def expected(i):
    n,k,scale=JOBS[i]
    values=inputs(i)
    high=int.from_bytes(b"\xa7"*8,"little")
    low=high&0xffffffff
    rows=values+[(high,low,low)]*(352-len(values))
    h=0
    for a in (x for row in rows for x in row):
        h=((h^(a&MASK))*1099511628211)&MASK
    for _,v,_ in rows:
        h=((h^v)*1099511628211)&MASK
    amount,key,_=values[-1] if values else rows[0]
    return [i,n,k,scale,len(values),h],(len(values)+key+amount)&MASK


def times(i):
    n=JOBS[i][0] or 1
    return max(256,(65536+n-1)//n)


def sources():
    return {p.name:build.digest(p.read_bytes()) for p in (SOURCE,PLAN,Path(__file__))}


def order(j):
    r=[(i+j//2*43)%len(JOBS) for i in range(len(JOBS))]
    return r[::-1] if j&1 else r


def executable(folder,input_path,identity):
    """Place the parent, private arrays, and both real insertion helpers at their original RVAs."""
    folder.mkdir(mode=0o700)
    path=input_path.resolve()
    data=path.read_bytes()
    require(build.digest(data)==identity and not any(t in str(path) for t in '\n"\\'),"image")
    binary=ELFFile(BytesIO(data))
    layout=[]
    assembly=[]
    regions={}
    def add(label,pc,body,attributes):
        layout.append(f"-Wl,--section-start=.{label}={pc:#x}")
        assembly.append(f'.section .{label},"{attributes}",@progbits\n'+body)
    def copy(label,pc,length,handle=""):
        location,=binary.address_offsets(pc,length)
        regions[pc]=data[location:location+length]
        add(label,pc,handle+f'.incbin "{path}",{location},{length}',"ax")
    copy("copy",START,END-START,".global copy_parent\ncopy_parent:\n")
    add("table",TABLE,".global definition_table\ndefinition_table: .quad 0","aw")
    for suffix in ("sre","aya"):
        s=binary.get_section_by_name(".text."+suffix)
        if s:
            copy(suffix,s["sh_addr"],s.data_size)
    assembly.append('.section .note.GNU-stack,"",@progbits')
    (folder/"layout.S").write_text("\n".join(assembly)+"\n")
    subprocess.run(["gcc","-c","layout.S","-o","layout.o"],cwd=folder,check=True)
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-fno-pie","-no-pie",
                    "-Wl,--build-id=none",*layout,SOURCE,"layout.o","-o","test"],cwd=folder,check=True)
    linked=(folder/"test").read_bytes()
    elf=ELFFile(BytesIO(linked))
    for pos,part in regions.items():
        at,=elf.address_offsets(pos,len(part))
        require(linked[at:at+len(part)]==part,"relocated copy code")
    obj=elf.get_section_by_name(".table")
    require(obj["sh_addr"]==TABLE and obj["sh_flags"]==3 and obj.data()==bytes(8),"definition slot")
    common={k:build.digest(elf.get_section_by_name(k).data()) for k in (".text",".rodata",".bss")}
    return dict(program=build.digest(linked),image=identity,common=common,
                regions={hex(a):build.digest(piece) for a,piece in regions.items()})


def check(rows,reference,j):
    require(len(rows)==len(JOBS),"incomplete workload")
    for row,i in zip(rows,order(j or 0),strict=True):
        sig,value=reference[i]
        count=times(i) if j is not None else 2
        require(row[:8]==sig+[count,value*count&MASK] and len(row)==9 and type(row[-1]) is int
                and (row[-1]>0 if j is not None else not row[-1]),"work mismatch",i,row,sig)


def collect(exe,reference,j):
    cmd=subprocess.run([exe,"check" if j is None else str(j)],text=True,capture_output=True,check=True)
    result=[list(map(int,s.split())) for s in cmd.stdout.splitlines()]
    check(result,reference,j)
    return result


def prepare(folder,paths,identities=LABELS):
    require(__debug__ and set(paths)==set(identities) and identities["O"]==ORIGINAL,"invalid pairing")
    folder.mkdir(mode=0o700,parents=True)
    ref=[expected(i) for i in range(len(JOBS))]
    programs={}
    for role,path in paths.items():
        entry=executable(folder/role,path,identities[role])
        sample=collect(folder/role/"test",ref,None)
        programs[role]=entry|dict(ordered=build.digest(json.dumps(sample).encode()))
        print(role,"complete",len(sample),programs[role]["ordered"],flush=True)
    require(len({r["ordered"] for r in programs.values()})==1 and
            all(p["common"]==programs["O"]["common"] for p in programs.values()),"different work or harness")
    record=dict(sources=sources(),programs=programs,spec=build.digest(json.dumps(ref).encode()),
                input_rows=sum(n for n,k,s in JOBS),outputs=sum(x[0][4] for x in ref),wide_checks=30)
    save(folder/"inputs.json",record)
    return record


def group(versions,tasks):
    output={}
    for a,b in versions:
        old,trial=tasks[a],tasks[b]
        rates=[Fraction(y-x,x) for x,y in zip(old,trial,strict=True)]
        change=median(rates)
        spread=max(Fraction(max(v)-min(v),median([Fraction(x) for x in v])) for v in (old,trial))
        trend="mixed"
        if abs(change)>spread:
            if max(rates)<0:trend="faster"
            if min(rates)>0:trend="slower"
        output[b+"/"+a]=dict(direction=trend,slower=sum(x>0 for x in rates),median_pct=float(change*100),
                              max_pct=float(max(rates)*100),spread_pct=float(spread*100))
    return output


def summary(data,orders=ORDER,bases=(("O","M"),("O","R"),("R","M")),identities=LABELS):
    meta=data["inputs"]
    require(data["cpu"]==CPU and data["order"]==orders and meta["sources"]==sources() and
            {k:v["image"] for k,v in meta["programs"].items()}==identities,"changed preparation")
    expected_rows=[expected(i) for i in range(len(JOBS))]
    require(meta["spec"]==build.digest(json.dumps(expected_rows).encode()),"changed oracle")
    samples=[{k:[] for k in identities} for _ in JOBS]
    for row,(j,k) in zip(data["runs"],((j,k) for j,seq in enumerate(orders) for k in seq),strict=True):
        require((row["round"],row["key"])==(j,k),"reordered")
        check(row["rows"],expected_rows,j)
        for i,vec in zip(order(j),row["rows"],strict=True):
            samples[i][k].append(vec[-1])
    results={}
    for i,(n,shape,scale) in enumerate(JOBS):
        values=samples[i]
        require(all(len(v)==len(orders) for v in values.values()),"missing comparison")
        results[f"{scale}/{STYLES[shape]}/{n}"]=dict(
            typical={k:median(x)/times(i) for k,x in values.items()},
            worst={k:max(x)/times(i) for k,x in values.items()},compare=group(bases,values))
    return results


def run(folder,other,orders=ORDER):
    files=[folder/"inputs.json",other/"inputs.json"]
    require(folder!=other and files[0].read_bytes()==files[1].read_bytes(),"independent builds")
    inputs=json.loads(files[0].read_bytes())
    require(sources()==inputs["sources"],"source mismatch")
    for role,m in inputs["programs"].items():
        require(all(build.digest((f/role/"test").read_bytes())==m["program"] for f in (folder,other)),
                "different parent",role)
    ref=[expected(i) for i in range(len(JOBS))]
    os.sched_setaffinity(0,{CPU})
    require(os.sched_getaffinity(0)=={CPU},"affinity")
    out=dict(cpu=CPU,order=orders,inputs=inputs,runs=[])
    with (folder/"runs.jsonl").open("x") as log:
        for j,keys in enumerate(orders):
            for k in keys:
                record=dict(round=j,key=k,rows=collect(folder/k/"test",ref,j))
                print(json.dumps(record,separators=(",",":")),file=log,flush=True)
                out["runs"].append(record)
            print(j,keys,flush=True)
    with (folder/"timing.json").open("x") as dest:
        print(json.dumps(out,separators=(",",":"),sort_keys=True),file=dest)
    return out


def display(data):
    table=summary(data)
    for k in list(table.values())[0]["compare"]:
        print(k,Counter(v["compare"][k]["direction"] for v in table.values()))
    for label,entry in table.items():
        if label.split("/")[-1] not in ("1","203","337"):
            continue
        print(label,*(round(entry["typical"][s],2) for s in LABELS),
              *(round(v["median_pct"],2) for v in entry["compare"].values()))


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","time","report"))
    parser.add_argument("folder",type=Path)
    parser.add_argument("--other",type=Path)
    parser.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    parser.add_argument("--products",type=Path,default=Path("../build/static-recompile/candidates"))
    args=parser.parse_args()
    folder=args.folder.resolve()
    if args.action=="prepare":
        prepare(folder,dict(O=args.stock,M=args.products/"v28m/stellaris",R=args.products/"v9/stellaris"))
    elif args.action=="time":
        display(run(folder,args.other.resolve()))
    else:
        display(json.loads(folder.read_bytes()))
