"""Full native predicate timings driven by the checked original query history."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
from patcher import build
from verification import flag_cursor as proof
from verification.root_flow import require
from . import flag_page as old,flag_trace_data as source


PLAN=old.HERE/"flag-trace-plan.zh-CN.md"
CONTROL=old.HERE/"flag-page.json"
CERT=old.HERE.parent/"evidence/flag-cursor.json"
MAIN=Path(__file__).with_suffix(".c")
KEYS=("O","R","D","I","L","S","Z8")
ORDERS=tuple(order for i in range(len(KEYS)) for row in (KEYS[i:]+KEYS[:i],) for order in (row,row[::-1]))
BASE=("O","R","Z8")


def ingredients():
    return {p.name:build.digest(p.read_bytes()) for p in
            (Path(__file__),MAIN,Path(proof.__file__),Path(source.__file__),PLAN,CERT,CONTROL,source.SOURCE)}


def collect(path,identity,items,dry):
    require(build.digest(path.read_bytes())==identity,"changed binary")
    rows=subprocess.check_output([str(path.resolve())],timeout=90)
    stamps=[]
    for j,(q,v) in enumerate(zip(items,old.FIELDS.iter_unpack(rows),strict=True)):
        expected=(j,q["spans"],q["calls"],q["answer"],q["calls"] if dry else q["total"])
        require(v[:5]==expected and bool(v[5])!=dry,"result or workload",j)
        stamps.append(v[5])
    return stamps


def prepare_native(inputs,items,folder,stock,z8):
    """Keep the previously measured predicate, getter and helpers at their original locations."""
    control=json.loads(CONTROL.read_bytes())
    old.check_profile(control)
    cert=json.loads(CERT.read_bytes())["variants"]
    results={}
    with TemporaryDirectory() as tmp:
        d=Path(tmp)
        (d/"recorded.inc").write_bytes(inputs)
        for mode,check in (("test",1),("trial",0)):
            subprocess.run(["gcc","-c","-ffreestanding","-fno-pic","-fno-builtin","-fno-stack-protector",
                            "-fno-tree-loop-distribute-patterns","-Wall","-Wextra","-Werror","-O2","-I.",
                            "-DCHECK_ONLY="+str(check),MAIN,"-o",d/(mode+".o")],check=True,cwd=d)
        for k,product in (("O",stock),("R",old.PRIVATE/"v9/stellaris"),("Z8",z8)):
            file=d/k
            known=control["programs"][k]
            require(old.link(file,product.read_bytes(),k)==known,"old runner changed")
            for mode in ("test","trial"):
                # Limit the executable segment to code and place constant replay
                # data on a separate read-only segment.
                layout=(file/"layout.ld").read_text().replace("variables PT_LOAD FLAGS(6);",
                    "variables PT_LOAD FLAGS(6); observations PT_LOAD FLAGS(4);")
                layout=layout.replace(" *(.rodata*)","").replace("/DISCARD/",
                    ".observations 0x7000000 : { *(.rodata*) } :observations\n /DISCARD/")
                (file/"fixture.ld").write_text(layout)
                subprocess.run(["ld","--build-id=none","-T","fixture.ld","units.o",d/(mode+".o"),
                                "-o","assembled"],check=True,cwd=file)
                previous=ELFFile(BytesIO((file/mode).read_bytes()))
                data=(file/"assembled").read_bytes()
                elf=ELFFile(BytesIO(data))
                for before in previous.iter_sections():
                    if not before.name.startswith(".guest_"):
                        continue
                    after=elf.get_section_by_name(before.name)
                    require(before.data()==after.data() and all(before[p]==after[p] for p in
                            ("sh_addr","sh_size","sh_flags")),"changed guest mapping",before.name)
                for label in (tuple(proof.CODE) if k=="O" else (k,)):
                    ptr=elf.get_section_by_name(".guest_predicate")
                    where,=elf.address_offsets(proof.START,ptr.data_size)
                    require(where==ptr["sh_offset"] and ptr["sh_addr"]==proof.START,"predicate mapping")
                    final=bytearray(data)
                    if label in proof.CODE:
                        a=where+proof.SHORT-proof.START
                        require(final[a:a+9]==proof.CODE["O"],"parent operand")
                        final[a:a+9]=proof.CODE[label]
                        require(build.digest(final[where:where+ptr.data_size])==cert[label]["predicate"],
                                "not the proved predicate")
                    linked=ELFFile(BytesIO(final))
                    for section in linked.iter_sections():
                        if not section.data_size or not section["sh_flags"]&2:
                            continue
                        base=section["sh_addr"]
                        owners=[q for q in linked.iter_segments() if q["p_type"]=="PT_LOAD" and
                                q["p_vaddr"]<=base and base+section.data_size<=q["p_vaddr"]+q["p_memsz"]]
                        need=5 if section["sh_flags"]&4 else 6 if section["sh_flags"]&1 else 4
                        require(len(owners)==1 and owners[0]["p_flags"]==need,"mapping",section.name)
                    path=folder/label/mode
                    path.parent.mkdir(exist_ok=True)
                    path.write_bytes(final)
                    path.chmod(0o500)
                    result=results.setdefault(label,{})
                    result[mode]=build.digest(final)
                    result[mode+"_code"]=build.digest(linked.get_section_by_name(".task").data())
                    result[mode+"_data"]=build.digest(linked.get_section_by_name(".observations").data())
                    result["parent"]=known["image"]
                    result["predicate"]=build.digest(final[where:where+ptr.data_size])
                    if mode=="test":
                        collect(path,result[mode],items,True)
            print(k,results[k]["trial"][:12],len(items),flush=True)
    return {k:results[k] for k in KEYS}


def prepare(folder,stock,z8,trace):
    header,records=source.header(source.recorded(trace))
    folder.mkdir(mode=0o700)
    binaries=prepare_native(header,records,folder,stock,z8)
    inputs=dict(ingredients=ingredients(),programs=binaries,records=records,cpu=old.CPU,
                header=build.digest(header),queries=source.QUERIES)
    validate(inputs)
    with (folder/"inputs.json").open("x") as f:
        print(json.dumps(inputs,indent=1),file=f)


def validate(data):
    require(data["ingredients"]==ingredients() and data["cpu"]==old.CPU and
            data["queries"]==source.QUERIES,"wrong experiment")
    reference=json.loads(source.SOURCE.read_bytes())["runs"][0]
    cert=json.loads(CERT.read_bytes())["variants"]
    programs=data["programs"]
    require(tuple(programs)==KEYS,"different products")
    for mode in ("test","trial"):
        for suffix in ("_code","_data",""):
            require(len({p[mode+suffix] for p in programs.values()})==(1 if suffix else len(KEYS)),
                    "driver mismatch or identical binary")
    for k,p in programs.items():
        require(p["parent"]==old.PRODUCTS["O" if k in proof.CODE else k],"wrong base")
        if k in proof.CODE:
            require(cert[k]["queries"]["reads_and_exits"]["status"]=="unsat" and
                    p["predicate"]==cert[k]["predicate"],"missing proof")
    controls={label:source.signature(label,rows) for label,rows in source.tasks([])}
    live={"live/"+str(step):w for step,w in zip(source.STEPS,reference["windows"],strict=True)
          if w["replay"]["count"]}
    require(live and [r["name"] for r in data["records"]]==[*live,*controls],"different schedule")
    for row in data["records"]:
        label=row["name"]
        if label in controls:
            require(row==controls[label],"different synthetic query",label)
        else:
            w=live[label]
            n=row["calls"]
            require(n==w["replay"]["count"] and row["total"]==n*((source.QUERIES+n-1)//n) and
                    0<n<=512 and 0<=row["changes_page"]<=n and row["reads"]>=row["hits"] and
                    row["affected"]==row["reads"]-row["hits"] and
                    0<=row["first"]<=row["hits"]<=n and 1<=row["spans"]<=n,"wrong live series")
            if n==w["count"]:
                missed=w["indices"].get("-1",0)
                expected=sum(((int(i)&~255)|1)*m for i,m in w["indices"].items() if int(i)>=0)
                require((row["hits"],row["first"],row["answer"],row["reads"],row["changes_page"])==
                        (n-missed,w["indices"].get("0",0),expected,w["reads"],w["details"]["crossing_prefixes"]),
                        "inconsistent window totals")
    return data["records"]


def measure(folder,*,validate_data=validate):
    data=json.loads((folder/"inputs.json").read_bytes())
    records=validate_data(data)
    os.sched_setaffinity(0,{old.CPU})
    trials=data["runs"]=[]
    with (folder/"processes.jsonl").open("x") as log:
        for i,order in enumerate(ORDERS):
            for k in order:
                timers=collect(folder/k/"trial",data["programs"][k]["trial"],records,False)
                v=dict(group=i,key=k,times=timers)
                print(json.dumps(v,separators=(",",":")),file=log,flush=True)
                trials.append(v)
            print(i+1,len(trials),flush=True)
    summary(data,validate_data=validate_data)
    with (folder/"result.json").open("x") as f:
        print(json.dumps(data,separators=(",",":")),file=f)


def compare(test,base,n):
    require(len(test)==len(base)==len(ORDERS),"pair count")
    ratios=[t/b-1 for t,b in zip(test,base,strict=True)]
    def spread(q):
        return (max(q)-min(q))/median(q)
    center=median(ratios)
    direction="mixed"
    if abs(center)>max(spread(test),spread(base)):
        if max(ratios)<0:
            direction="faster"
        if min(ratios)>0:
            direction="slower"
    return dict(change=center,slow=sum(q>0 for q in ratios),direction=direction,highest=max(ratios),
                median_ns=median(test)/n,max_ns=max(test)/n,spread=spread(test))


def results(data,*,validate_data=validate):
    records=validate_data(data)
    samples={k:[] for k in KEYS}
    for row,(group,k) in zip(data["runs"],((j,k) for j,seq in enumerate(ORDERS) for k in seq),strict=True):
        require((row["group"],row["key"])==(group,k) and len(row["times"])==len(records)
                and all(type(t) is int and t>0 for t in row["times"]),"order or time")
        samples[k].append(row["times"])
    return {r["name"]:{k:{b:compare([q[i] for q in samples[k]],[q[i] for q in samples[b]],r["total"])
                for b in (*BASE,"I")} for k in KEYS} for i,r in enumerate(records)}


def summary(data,*,validate_data=validate):
    table=results(data,validate_data=validate_data)
    status={}
    for k in KEYS:
        status[k]={}
        for b in BASE:
            values=[v[k][b] for name,v in table.items() if name.startswith("control/")]
            counts=Counter(v["direction"] for v in values)
            status[k][b]={label:counts[label] for label in ("faster","slower","mixed")}
            status[k][b]["warnings"]=sum(v["slow"]>=13 for v in values)
    return dict(controls=status,live={n:r for n,r in table.items() if n.startswith("live/")})


if __name__=="__main__":
    cmd=ArgumentParser(description=__doc__)
    cmd.add_argument("action",choices=("prepare","time","report"))
    cmd.add_argument("folder",type=Path)
    for opt in ("original","z8","trace"):
        cmd.add_argument("--"+opt,type=Path)
    args=cmd.parse_args()
    if args.action=="prepare":
        prepare(args.folder,args.original,args.z8,args.trace)
    elif args.action=="time":
        measure(args.folder)
    else:
        print(json.dumps(summary(json.loads(args.folder.read_bytes())),indent=1))
