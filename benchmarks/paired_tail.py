"""Native isolated copy parent with the original relative layout and signal controls."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
from itertools import combinations_with_replacement
from math import factorial,prod
import platform
import json
import os
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from patcher import build,ORIGINAL,RELEASE
from verification import paired_tail as p
from verification.root_flow import require
from . import copy_parent as native


ROOT=Path(__file__).resolve().parents[1]
FAULT=ROOT/"benchmarks/paired_tail_fault.cpp"
BENCH=ROOT/"benchmarks/paired_tail_time.cpp"
PLAN=ROOT/"benchmarks/paired-tail-time-plan.zh-CN.md"
SRE,HELPER=0x3829680,0x5910000
OUTPUT="destination keys records page stack".split()
REGISTERS="rax rbx rcx rdx rdi rsi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip eflags err trap".split()
COLUMNS=["kind","bytes","address","signal_code","mxcsr",*REGISTERS,*("xmm0_"+str(k) for k in range(4))]
WIDTHS=(16,4,4,16)
NAMES=("source","flags","key","record")


def encode(d):
    return (json.dumps(d,sort_keys=True,separators=(",",":"))+"\n").encode()


def extract(v):
    if isinstance(v,p.View):
        regions={"copy":(native.START,v[native.START:native.END]),
                 "aux":(SRE,v[SRE:SRE+0x880])}
        require(all(any(base<=address<=base+len(part)-len(data)
                    for base,part in regions.values()) for address,data in v.pieces.items()),
                "missing experimental code")
        if v.role!="A":
            require(not any(v.stock[SRE:SRE+0x880]),"original auxiliary region occupied")
        return regions
    data=v.read_bytes()
    require(build.digest(data)==RELEASE,"different release reference")
    elf=ELFFile(BytesIO(data))
    regions={"copy":(native.START,data[native.START:native.END])}
    for k,name,origin in (("aux",".text.sre",SRE),("fast",".text.aya",HELPER)):
        section=elf.get_section_by_name(name)
        require(section["sh_addr"]==origin and section["sh_flags"]==6,"different extension layout")
        regions[k]=(origin,section.data())
    return regions


def link(folder,v,source):
    folder.mkdir(mode=0o700)
    if source==BENCH:
        head,main=native.SOURCE.read_bytes().split(b"int main(")
        require(main.startswith(b"int argc,char** argv)"),"invalid source boundary")
        (folder/"parent.inc").write_bytes(head)
    flags=[]
    regions=extract(v)
    with (folder/"assembly.S").open("x") as f:
        for k,(base,data) in regions.items():
            (folder/(k+".bin")).write_bytes(data)
            flags.append(f"-Wl,--section-start=.{k}={base:#x}")
            print(f'.section .{k},"ax",@progbits',file=f)
            if k=="copy":
                print(".globl copy_parent\ncopy_parent:",file=f)
            print(f'.incbin "{k}.bin"',file=f)
        print('.section .table,"aw",@progbits\n.globl definition_table\ndefinition_table: .quad 0',file=f)
        print('.section .note.GNU-stack,"",@progbits',file=f)
    flags.append(f"-Wl,--section-start=.table={native.TABLE:#x}")
    subprocess.run(["as","--64","assembly.S","-o","block.o"],cwd=folder,check=True)
    cmd=["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-fno-pie","-no-pie",
         "-Wl,--build-id=none","-I.",*flags,source,"block.o","-o","test"]
    subprocess.run(cmd,cwd=folder,check=True)
    prog=(folder/"test").read_bytes()
    elf=ELFFile(BytesIO(prog))
    for k,(base,data) in regions.items():
        off,=elf.address_offsets(base,len(data))
        sec=elf.get_section_by_name("."+k)
        require(sec["sh_flags"]==6 and sec["sh_addr"]==base and sec.data()==data and
                prog[off:off+len(data)]==data,"changed linked procedure")
    table=elf.get_section_by_name(".table")
    require(table["sh_addr"]==native.TABLE and table.data()==bytes(8) and table["sh_flags"]==3,
            "changed table")
    shared={name:[sec["sh_addr"],build.digest(sec.data())] for name in (".text",".rodata",".bss")
            for sec in (elf.get_section_by_name(name),)}
    return dict(binary=build.digest(prog),harness=shared,
                copied={hex(base):build.digest(data) for base,data in regions.values()})


def fault_rows(folder):
    result=subprocess.run([folder/"test"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    require(result.returncode==0 and not result.stderr,"fault probe",result.returncode,result.stderr)
    table={}
    spec=[(k,i)for k,w in enumerate(WIDTHS) for i in range(w)]
    for pair,line in zip(spec,result.stdout.splitlines(),strict=True):
        cols=line.split()
        r=dict(zip(COLUMNS,map(int,cols[:len(COLUMNS)]),strict=True))
        for tag,body,n in zip(OUTPUT,cols[len(COLUMNS):],(184,16,64,32,256),strict=True):
            require(len(body)==2*n,"truncated memory",tag)
            r[tag]=build.digest(bytes.fromhex(body.decode()))
        require(pair==(r["kind"],r["bytes"]) and r["signal_code"]==2 and r["trap"]==14 and
                not r["address"]%4096 and r["mxcsr"]==0x1f80,"bad access")
        require(bool(r["err"]&2)==(r["kind"]>=2),"wrong access type")
        table[pair]=r
    return table,build.digest(result.stdout)


def faults(stock,roles="ACQ"):
    machines={}
    notes={}
    with TemporaryDirectory() as tmp:
        for name in roles:
            folder=Path(tmp)/name
            v=p.View(stock,name)
            item=notes[name]=link(folder,v,FAULT)
            machines[name],item["raw"]=fault_rows(folder)
            require(item["harness"]==notes["A"]["harness"],"different harness")
    first=machines["A"]
    findings={}
    for name,table in machines.items():
        summary=findings[name]={}
        for (kind,i),row in table.items():
            old=first[kind,i]
            require(old["rip"]==(0xa2ae11,0xa2ae2b,0xa2b2cb,0xa2b47b)[kind],"wrong original fault")
            diff={k:[old[k],row[k]] for k in old if row[k]!=old[k]}
            require(set(diff)<=set(REGISTERS[:18]),"changed fault event or prior memory",kind,i,diff)
            label=NAMES[kind]
            if not i:
                summary[label]=dict(count=0,different=0,first=diff,pc=[hex(old["rip"]),hex(row["rip"])])
            sample=summary[label]
            sample["count"]+=1
            sample["different"]+=int(bool(diff))
            require(set(diff)==set(sample["first"]),"nonuniform fault class",label)
    return dict(programs=notes,results=findings,
                inputs={obj.name:build.digest(obj.read_bytes()) for obj in
                        (FAULT,p.SOURCE,p.PLAN,Path(p.__file__))})

SCHEDULE=("AC","AQ","RC","RQ","AA")
CPU=2
ROUNDS=8
JOBS=native.JOBS+tuple((n,k,100000) for k in (5,6) for n in native.SIZES[1:])
FOCUS=(0,5,6)


def program(round_id):
    seq=list(SCHEDULE)
    seq=seq[round_id%len(seq):]+seq[:round_id%len(seq)]
    return [(pair,pos,pair[pos]) for pair in seq for pos in ((1,0) if round_id&1 else (0,1))]


def sequence(j):
    r=[(i+j//2*43)%len(JOBS) for i in range(len(JOBS))]
    return r[::-1] if j&1 else r


def oracle(i):
    n,k,factor=JOBS[i]
    hi=0xa7a7a7a7a7a7a7a7
    lo=hi&0xffffffff
    data=[]
    for j in range(n):
        key=(149*(j%127)+571)%1024
        t=key*261+key//11
        ok=k==0 or k in (4,5) and t%4==1 or k==6 and t%16!=2
        if ok:
            mag=((123498769+313*j)*factor)//100000
            data.append((mag if j%2 else -mag,key,0x91300000+j))
    rows=data+[(hi,lo,lo)]*(352-len(data))
    h=0
    for r in [u for x in rows for u in x]+[v[1] for v in rows]:
        h=((h^(r&native.MASK))*1099511628211)&native.MASK
    a,b,_=rows[len(data)-1]
    val=[i,n,k,factor,len(data),h],(len(data)+a+b)&native.MASK
    if k<=4:
        require(val==native.expected(i),"original model mismatch")
    return val


def iterations(n):
    return max(1024,(262144+max(n,1)-1)//max(n,1))


def validate(result,ref,j):
    require(len(result)==len(JOBS)==224,"unexpected number of parent calls")
    for row,i in zip(result,sequence(j or 0),strict=True):
        fixed,digest=ref[i]
        reps=iterations(fixed[1]) if j is not None else 2
        require(row[:8]==fixed+[reps,digest*reps&native.MASK] and len(row)==9 and
                all(type(x) is int for x in row) and
                (row[8]>0 if j is not None else row[8]==0),"wrong body, order or return",i,row)


def execute(exe,j):
    proc=subprocess.Popen([exe,"check" if j is None else str(j)],
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    out,err=proc.communicate()
    return dict(pid=proc.pid,status=proc.returncode,stderr=err.decode(),stdout=build.digest(out),
                rows=[list(map(int,line.split())) for line in out.splitlines()])


def dependencies():
    names=(native.SOURCE,Path(native.__file__),Path(__file__),Path(p.__file__),
           p.SOURCE,FAULT,BENCH,PLAN,p.PLAN)
    return {str(x.relative_to(ROOT)):build.digest(x.read_bytes()) for x in names}


def save(path,data):
    with path.open("xb") as f:
        f.write(encode(data))


def environment():
    lines=Path("/proc/cpuinfo").read_text().splitlines()
    model=next(v.split(":",1)[1].strip() for v in lines if v.startswith("model name"))
    tools={tool:subprocess.check_output([tool,"--version"]).splitlines()[0].decode()
           for tool in ("as","ld","g++")}
    return dict(cpu=CPU,model=model,kernel=platform.release(),tools=tools,
                quota=Path("/sys/fs/cgroup/cpu.max").read_text().strip())


def preflight(folder,stock,release):
    require(ORIGINAL==build.digest(stock),"incorrect A")
    folder.mkdir(mode=0o700)
    programs={}
    ref=list(map(oracle,range(len(JOBS))))
    with TemporaryDirectory() as tmp:
        for name in "ACQR":
            v=p.View(stock,name) if name!="R" else release
            rec=link(folder/name,v,BENCH)
            other=link(Path(tmp)/name,v,BENCH)
            require(rec==other,"failed second build")
            ctrl=execute(folder/name/"test",None)
            require(ctrl["status"]==0 and not ctrl["stderr"],"failed process",name,ctrl["stderr"])
            validate(ctrl["rows"],ref,None)
            programs[name]=dict(**rec,check=ctrl["stdout"])
            require(programs["A"]["harness"]==rec["harness"] and programs["A"]["check"]==ctrl["stdout"],
                    "incomparable references",name)
            print(name,rec["binary"],"matched",len(ctrl["rows"]),flush=True)
    plan=dict(environment=environment(),inputs=dependencies(),images={"A":ORIGINAL,"R":RELEASE},
              rounds=ROUNDS,programs=programs,ref=build.digest(encode(ref)),wide=30,
              orders=[program(j) for j in range(ROUNDS)])
    save(folder/"preflight.json",plan)
    return plan


def time_programs(folder):
    os.sched_setaffinity(0,{CPU})
    require(os.sched_getaffinity(0)=={CPU},"affinity")
    ref=list(map(oracle,range(len(JOBS))))
    plan=json.loads((folder/"preflight.json").read_bytes())
    require(plan["environment"]==environment() and plan["inputs"]==dependencies()
            and plan["ref"]==build.digest(encode(ref)) and
            plan["orders"]==json.loads(encode([program(j)for j in range(ROUNDS)])),"stale input")
    for label,pin in plan["programs"].items():
        require(build.digest((folder/label/"test").read_bytes())==pin["binary"],"changed executable")
    with (folder/"raw.jsonl").open("xb") as log:
        for j in range(ROUNDS):
            for pair,pos,name in program(j):
                before=Path("/proc/loadavg").read_text().split()[:3]
                row=execute(folder/name/"test",j)
                d=dict(**row,cycle=j,pair=pair,position=pos,role=name,load=before)
                log.write(encode(d))
                log.flush()
                require(d["status"]==0 and not d["stderr"],"failed measurement",name)
                validate(d["rows"],ref,j)
            print("round",j+1,flush=True)

def weights():
    w=Counter()
    for row in combinations_with_replacement(range(ROUNDS),ROUNDS):
        w[row[3],row[4]]+=factorial(ROUNDS)//prod(factorial(n) for n in Counter(row).values())
    require(sum(w.values())==ROUNDS**ROUNDS,"missing resamples")
    return w


def interval(pairs,mass):
    v=sorted(pairs)
    require(len(v)==ROUNDS,"incorrect sample count")
    cdf=0
    out=[]
    for value,weight in sorted(((v[i]+v[j])/2,n) for (i,j),n in mass.items()):
        cdf+=weight
        if not out and 40*cdf>=ROUNDS**ROUNDS:
            out.append(value)
        if 40*cdf>=39*(ROUNDS**ROUNDS):
            out.append(value)
            break
    require(len(out)==2,"bootstrap mass")
    return out


def stats(left,right,noise,mass):
    ratios=[100*(y/x-1) for x,y in zip(left,right,strict=True)]
    low,high=interval(ratios,mass)
    spreads=[100*(max(q)-min(q))/median(q) for q in (left,right)]
    center=median(ratios)
    threshold=max(*spreads,noise)
    direction="unclear"
    if max(ratios)<0 and high<0 and center<-threshold:
        direction="faster"
    elif min(ratios)>0 and low>0 and center>threshold:
        direction="slower"
    return dict(change=center,interval=[low,high],range=[min(ratios),max(ratios)],pair=ratios,
                median=[median(q) for q in (left,right)],worst=[max(q) for q in (left,right)],
                spread=spreads,aa=noise,direction=direction)


def evaluate(plan,raw):
    ref=list(map(oracle,range(len(JOBS))))
    require(plan["images"]=={"A":ORIGINAL,"R":RELEASE} and plan["inputs"]==dependencies()
            and plan["ref"]==build.digest(encode(ref)) and plan["rounds"]==ROUNDS and
            plan["wide"]==30 and plan["environment"]["cpu"]==CPU and
            plan["orders"]==json.loads(encode([program(j) for j in range(ROUNDS)])),
            "different preflight")
    setup=plan["programs"]
    require(set(setup)==set("ACQR") and len({v["binary"]for v in setup.values()})==4 and
            len({v["check"]for v in setup.values()})==1 and
            all(v["harness"]==setup["A"]["harness"]for v in setup.values()),"incorrect builds")
    lines=list(map(json.loads,raw.splitlines()))
    schedule=[(j,*x)for j in range(ROUNDS) for x in program(j)]
    require(len(lines)==len({v["pid"]for v in lines})==len(schedule)==80,"lost or reused processes")
    times={tag:[[[]for i in JOBS] for side in (0,1)] for tag in SCHEDULE}
    for r,expected in zip(lines,schedule,strict=True):
        require((r["cycle"],r["pair"],r["position"],r["role"])==expected and
                r["status"]==0 and not r["stderr"],"unmatched run")
        rows=r["rows"]
        require(build.digest("".join(" ".join(map(str,q))+"\n" for q in rows).encode())==r["stdout"],
                "tampered measurements")
        validate(rows,ref,r["cycle"])
        for entry in rows:
            times[r["pair"]][r["position"]][entry[0]].append(entry[-1]/entry[6])
    mass=weights()
    scores={}
    for i,(n,k,f) in enumerate(JOBS):
        aa=times["AA"]
        noise=max(abs(100*(y/x-1)) for x,y in zip(aa[0][i],aa[1][i],strict=True))
        scores[f"{n}/{k}/{f}"]={tag:stats(t[0][i],t[1][i],noise,mass) for tag,t in times.items()}
    outcome={}
    require(len(scores)==224,"wrong workload")
    for tag in SCHEDULE:
        selected={key:v[tag] for key,v in scores.items() if key in {f"203/{k}/100000" for k in FOCUS}}
        count=Counter(v[tag]["direction"] for v in scores.values())
        failures=[k for k,t in scores.items() if t[tag]["direction"]=="slower"]
        accept=(tag!="AA" and not failures and len(selected)==3 and
                all(v["direction"]=="faster" and v["change"]<=-10 and v["worst"][1]<=v["worst"][0]
                    for v in selected.values()))
        outcome[tag]=dict(selected=selected,count=dict(count),warnings=failures,cost_only=accept)
    return dict(raw=build.digest(raw),preflight=build.digest(encode(plan)),bootstrap=sum(mass.values()),
                processes=len(lines),per_program=len(JOBS),results=outcome),scores


def replay(folder):
    meta=(folder/"preflight.json").read_bytes()
    plan=json.loads(meta)
    require(encode(plan)==meta,"changed metadata")
    return evaluate(plan,(folder/"raw.jsonl").read_bytes())


def main():
    cli=ArgumentParser()
    cli.add_argument("action",choices=["prepare","time","report","replay"])
    cli.add_argument("folder",type=Path)
    cli.add_argument("--stock",type=Path)
    cli.add_argument("--release",type=Path)
    args=cli.parse_args()
    root=args.folder.resolve()
    if args.action=="prepare":
        preflight(root,args.stock.read_bytes(),args.release)
        return
    if args.action=="time":
        time_programs(root)
        return
    result,_=replay(root)
    if args.action=="report":
        save(root/"summary.json",result)
    else:
        require(encode(result)==(root/"summary.json").read_bytes(),"different summary")
    for tag,v in result["results"].items():
        print(tag,v["count"],"cost",v["cost_only"])
        for key,item in v["selected"].items():
            print(key,*(round(q,2)for q in [*item["median"],item["change"],*item["interval"],
                                             *item["spread"],item["aa"]]),item["direction"])


if __name__=="__main__":
    main()
