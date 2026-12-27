"""Z/P comparison. Preserve the 416 old tasks, test the amount arm separately."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,RELEASE,build
from verification import economy_dual as d,economy_dual_zero as z,economy_dual_zero_check as checks
from verification.root_flow import require
from . import economy_dual as old,ordered_scan as parent


PLAN=parent.HERE/"economy-dual-zero-plan.zh-CN.md"
KEYS=("O","R","Z","P")
ORDER=("ORZP","RPOZ","PZRO","ZOPR","RPOZ","ORZP","ZOPR","PZRO")
BATCHES=("ordinary","amounts")
TAGS=("min","negative","zero","one","below","limit","over","max")
SELECTED=(1,2,3,8,31,32,33,108,211,337)
LENGTHS=dict(ordinary=old.LENGTHS,amounts=SELECTED)
CASES=dict(ordinary=old.CASES,amounts=[f"{k}/{shape}/{n}/{tag}"
                                      for k in parent.PARENTS[:2] for n in SELECTED
                                      for tag in TAGS for shape in parent.CASES[1:]])


def sources():
    files=(Path(__file__),Path(old.__file__),Path(z.__file__),Path(checks.__file__),
           checks.SOURCE,z.SOURCE,z.PRIOR,z.HISTORY,PLAN)
    return old.sources()|{str(p.relative_to(parent.HERE.parent)):build.digest(p.read_bytes()) for p in files}


def driver(mode,dry):
    text=old.history.driver(dry)
    def swap(a,b):
        nonlocal text
        require(text.count(a)==1,"unmatched test driver",a)
        text=text.replace(a,b)
    swap("for (int p = 1; p < 2; ++p)","for (int p = 0; p < 2; ++p)")
    if mode=="ordinary":
        return text
    swap("static unsigned char answer;", """static unsigned char answer;
static int mode = -1;
static const int64_t prices[] = {INT64_MIN, -1, 0, 1, 99999, 100000, 100001, INT64_MAX};""")
    swap("for (uint32_t j = 0; j != n; ++j) records[j][0] = j + 1;", """for (uint32_t j = 0; j != n; ++j) {
        records[j][0] = mode < 0 ? (int64_t)j + 1 : prices[mode];
        flags[(KEY+j)*0xb0+0xa8] = mode < 0 ? 0 : 0x20;
    }""")
    swap("""expected[i] = index < n ? key + 0x10000 : ABSENT;
            *wanted_calls += (index < n);""","""int positive = index < n && records[index][0] > 0;
            expected[i] = positive ? key + 0x10000 : ABSENT;
            *wanted_calls += positive;""")
    swap("guards(p);","mode = -1;\n        guards(p);")
    swap("for (int d = 0; d < 4; ++d) {","""for (int task = 0; task < 24; ++task) {
                int d = 1 + task % 3;
                mode = task / 3;""")
    swap("(unsigned)p, (unsigned)d, n,","(unsigned)p, (unsigned)task, n,")
    return text


def relink(folder,origin,raw,parts):
    folder.mkdir(mode=0o700)
    (folder/"segments.S").write_text((origin/"segments.S").read_text()+"\n"+d.extra_asm(folder,parts))
    script=(origin/"layout.ld").read_text()
    require(script.count("runner PT_LOAD")==script.count(".ord_zero ")==1,"different layout")
    script=script.replace("runner PT_LOAD","dual PT_LOAD FLAGS(5); runner PT_LOAD")
    page=d.AT["econ_category"]&-4096
    script=script.replace(".ord_zero ",f".dual {page:#x} : {{ *(.dual) }} :dual\n.ord_zero ")
    (folder/"layout.ld").write_text(script)
    subprocess.run(["gcc","-c","segments.S","-o","segments.o"],cwd=folder,check=True)
    subprocess.run(["ld","--build-id=none","-T","layout.ld","segments.o",origin/"runner.o",
                    "-o","parent"],cwd=folder,check=True)
    path=folder/"parent"
    program=bytearray(path.read_bytes())
    require(len(program)<1<<20,"only isolated test programs")
    elf=ELFFile(BytesIO(program))
    for item in parts.values():
        for pc,part in item.changes.items():
            at,=elf.address_offsets(pc,len(part))
            require(program[at:at+len(part)]==raw[pc:pc+len(part)],"different preimage")
            program[at:at+len(part)]=part
    path.write_bytes(program)
    path.chmod(0o500)
    elf=ELFFile(BytesIO(program))
    for name,item in parts.items():
        section=elf.get_section_by_name(".ord_"+name.removeprefix("econ_"))
        start=section["sh_addr"]
        require(section.data()==item.projection(raw,start,start+section.data_size),"altered caller outside Z/P")
    return checks.compare_binary(path,raw,parts)


def invoke(path,digest,mode,dry):
    if mode=="ordinary":
        return old.run(path,digest,dry=dry)
    require(build.digest(path.read_bytes())==digest,"changed amount harness")
    records=subprocess.check_output([path],timeout=120)
    answers,times=[],[]
    for label,(k,i,n,count,total,calls,ns) in zip(CASES[mode],parent.RECORD.iter_unpack(records),strict=True):
        expected=f"{parent.PARENTS[k]}/{parent.CASES[i%3+1]}/{n}/{TAGS[i//3]}"
        require(expected==label and count>0 and (ns==1 if dry else ns>1),"wrong task",label)
        require(calls<=count and (calls==0 if i//3<3 else calls>0),"incorrect callback count",label)
        answers.append([count,total,calls])
        times.append(ns)
    return answers,times


def fixtures(folder,raw,parts,mode,dry):
    folder.mkdir(mode=0o700)
    (folder/old.RUNNER.name).write_text(driver(mode,dry))
    programs={}
    answers=None
    for k in KEYS:
        output=folder/k
        if k in ("O","R"):
            path=d.STOCK if k=="O" else parent.PRIVATE/"v9/stellaris"
            with patch.object(parent,"HERE",folder):
                digest=parent.link_checked(path,output,LENGTHS[mode],old.WORK,
                                           raw if k=="O" else path.read_bytes(),
                                           ORIGINAL if k=="O" else RELEASE)["executable"]
        else:
            digest=relink(output,folder/"O",raw,parts[k])
        program=output/"parent"
        elf=ELFFile(BytesIO(program.read_bytes()))
        programs[k]=dict(program=digest,runner=build.digest(elf.get_section_by_name(".runner").data()))
        if dry:
            current,_=invoke(program,digest,mode,True)
            if answers is None:
                answers=current
            require(current==answers,"changed amount, result or callback",k,mode)
    return programs,answers


def validate(plan):
    require(plan["sources"]==sources() and plan["cpu"]==old.CPU and plan["work"]==old.WORK and
            plan["order"]==list(ORDER) and plan["batches"]==list(BATCHES) and plan["cases"]==CASES,"plan")
    for column in zip(*ORDER,strict=True):
        require(Counter(column)==dict.fromkeys(KEYS,2),"position")
    require(Counter((x,y) for row in ORDER for x,y in zip(row,row[1:])) ==
            {(a,b):2 for a in KEYS for b in KEYS if a!=b},"predecessor")
    earlier=json.loads(z.HISTORY.read_bytes())
    old.summarize(earlier)
    for kind in BATCHES:
        record=plan[kind]
        require(len(record["answers"])==len(CASES[kind]),"task count")
        if kind=="ordinary":
            require(record["answers"]==earlier["plan"]["answers"],"changed B inputs")
        for step in ("dry","timed"):
            programs=record[step]
            require(set(programs)==set(KEYS) and len({r["runner"] for r in programs.values()})==1 and
                    len({r["program"] for r in programs.values()})==4,"harness identity")
            if kind=="ordinary":
                require(all(programs[k]==earlier["plan"][step][k] for k in ("O","R")),"earlier baseline")


def prepare(folder):
    folder.mkdir(mode=0o700,parents=True)
    raw=d.stock()
    reference=z.baseline(folder,raw)
    parts={k:z.assemble(folder/k,raw,reference,k) for k in z.VARIANTS}
    evidence=checks.verify(folder,raw,reference,parts)
    old.save(folder/"proof.json",evidence)
    plan=dict(sources=sources(),proof=build.digest((folder/"proof.json").read_bytes()),
              cpu=old.CPU,work=old.WORK,order=list(ORDER),batches=list(BATCHES),cases=CASES)
    for mode in BATCHES:
        dry,answers=fixtures(folder/("dry-"+mode),raw,parts,mode,True)
        timed,_=fixtures(folder/("timed-"+mode),raw,parts,mode,False)
        plan[mode]=dict(dry=dry,timed=timed,answers=answers)
    validate(plan)
    old.save(folder/"plan.json",plan)
    print(build.digest((folder/"plan.json").read_bytes()),flush=True)
    return plan


def measure(folder):
    plan=json.loads((folder/"plan.json").read_bytes())
    validate(plan)
    require(build.digest((folder/"proof.json").read_bytes())==plan["proof"],"proof digest")
    os.sched_setaffinity(0,{old.CPU})
    require(os.sched_getaffinity(0)=={old.CPU},"CPU")
    runs=[]
    with (folder/"runs.jsonl").open("x") as f:
        for mode in BATCHES:
            for i,order in enumerate(ORDER):
                for j,key in enumerate(order):
                    path=folder/("timed-"+mode)/key/"parent"
                    values,times=invoke(path,plan[mode]["timed"][key]["program"],mode,False)
                    require(values==plan[mode]["answers"],"changed outputs",key,mode)
                    record=dict(mode=mode,round=i,slot=j,key=key,ns=times)
                    print(json.dumps(record,separators=(",",":")),file=f,flush=True)
                    runs.append(record)
    with (folder/"result.json").open("x") as out:
        print(json.dumps(dict(plan=plan,runs=runs),separators=(",",":")),file=out)


def summarize(data):
    plan=data["plan"]
    validate(plan)
    require(len(data["runs"])==len(BATCHES)*32,"missing completed processes")
    stats={}
    for batch,mode in enumerate(BATCHES):
        samples={k:[] for k in KEYS}
        for index,row in enumerate(data["runs"][32*batch:32*(batch+1)]):
            i,j=divmod(index,4)
            require((row["mode"],row["round"],row["slot"],row["key"])==(mode,i,j,ORDER[i][j]) and
                    len(row["ns"])==len(CASES[mode]) and all(type(x)is int and x>1 for x in row["ns"]),
                    "changed work order")
            samples[row["key"]].append(row["ns"])
        out=stats[mode]={}
        for i,task in enumerate(CASES[mode]):
            work=plan[mode]["answers"][i][0]
            ns={key:[a[i] for a in rows] for key,rows in samples.items()}
            pairs={}
            for k in ("Z","P"):
                for control in ("O","R"):
                    x,y=ns[k],ns[control]
                    changes=[100*(a/b-1) for a,b in zip(x,y,strict=True)]
                    spread=100*max((max(t)-min(t))/median(t) for t in (x,y))
                    direction="mixed"
                    if abs(median(changes))>spread:
                        if min(changes)>0:
                            direction="slower"
                        if max(changes)<0:
                            direction="faster"
                    pairs[k+"/"+control]=dict(pct=median(changes),changes=changes,direction=direction,
                                              slower=sum(t>0 for t in changes))
            out[task]=dict(pairs=pairs,ns={k:median(a)/work for k,a in ns.items()},
                           worst={k:max(a)/work for k,a in ns.items()})
    return stats


def display(data):
    for mode,report in summarize(data).items():
        for name in ("category","resource"):
            for comparison in ("Z/O","P/O","Z/R","P/R"):
                rows={k:r["pairs"][comparison] for k,r in report.items() if k.startswith(name+"/")}
                print(mode,name,comparison,dict(Counter(v["direction"] for v in rows.values())),
                      "warnings",sum(v["slower"]>=7 for v in rows.values()))
                if comparison.endswith("/O"):
                    print("slow", [k for k,v in rows.items() if v["direction"]=="slower"])
            if mode=="ordinary":
                for n in (0,1,2,3,31,32,33,108,211,337):
                    print(name,"miss",n,*[f'{report[f"{name}/miss/{n}"]["ns"][k]:.3f}' for k in KEYS])


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--receipt",type=Path)
    args=cli.parse_args()
    path=args.path.resolve()
    if args.action=="prepare":
        prepared=prepare(path)
        if args.receipt:
            saved=json.loads(args.receipt.read_bytes())
            summarize(saved)
            require(prepared==saved["plan"],"different non-timed build")
    elif args.action=="time":
        measure(path)
    else:
        display(json.loads(path.read_bytes()))
