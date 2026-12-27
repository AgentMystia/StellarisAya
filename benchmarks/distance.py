"""Compare grid sweep parents in fresh CPU-pinned processes. No live game."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from elftools.elf.elffile import ELFFile
from verification.distance import START, END, TABLES, VER, experiment, require

HERE = Path(__file__).resolve().parent
PLAN = HERE/"distance-plan.zh-CN.md"
NAMES = ("empty","one","two","seven","short31","zeros","ones","alternating","opposite",
         "bands","sparse","blocks","random")
WIDTHS = (0,1,2,7,31)+(512,)*8
ORDERS = ("SZTB","BTZS","ZTBS","SBTZ","TBSZ","ZSBT","BSZT","TZSB")


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def label(n):
    return NAMES[n//2] + ("/reset" if n%2 else "/repeated")


def files(folder):
    return {p:digest(folder/p) for p in ("S","Z","T","B","proof.json","constants",
                                        "S.sweep","Z.sweep","T.sweep","B.sweep")} | {
        "runner":digest(HERE/"distance.cpp"), "plan":digest(PLAN)}


def build(original, folder):
    proof=experiment(original,folder)
    runners=set()
    for key in VER:
        asm = f"""
            .section .sweep,"ax",@progbits
            .global sweep
            sweep:
            .incbin "{key}.sweep"
            .section .grid_tables,"a",@progbits
            .incbin "constants"
            .section .note.GNU-stack,"",@progbits
        """
        (folder/f"{key}.S").write_text(asm)
        subprocess.run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-O2","-no-pie",
                        "-Wl,--build-id=none",f"-Wl,--section-start=.sweep={START:#x}",
                        f"-Wl,--section-start=.grid_tables={TABLES[0]:#x}",HERE/"distance.cpp",
                        key+".S","-o",key],cwd=folder,check=True)
        elf=ELFFile(BytesIO((folder/key).read_bytes()))
        runners.add(sha256(elf.get_section_by_name(".text").data()).hexdigest())
        for name,at,path,perms in ((".sweep",START,key+".sweep",5),(".grid_tables",TABLES[0],"constants",4)):
            s=elf.get_section_by_name(name)
            expected=(folder/path).read_bytes()
            require(s["sh_addr"]==at and s.data()==expected,"different code or table",name)
            require(len(expected)==(END-START if at==START else 48),"length",name)
            require(any(seg["p_type"]=="PT_LOAD" and seg["p_flags"]==perms and seg.section_in_segment(s)
                        for seg in elf.iter_segments()), "wrong fixture mapping",key,name)
    require(len(runners)==1,"different CPU runner")
    (folder/"inputs.json").write_text(json.dumps(files(folder),indent=1,sort_keys=True)+"\n")
    return proof


def report(rows):
    cases=rows["cases"]
    require(rows["order"]==list(ORDERS) and rows["files"]["plan"]==digest(PLAN), "unplanned rounds")
    require(set(cases)=={label(t) for t in range(26)}, "missing case")
    result={}
    for t in range(26):
        name=label(t)
        c=cases[name]
        n=WIDTHS[t//2]
        require(c["width"]==n and c["calls"]>=256 and (not n or n*c["calls"]>=131072),name,"too little work")
        ns=c["ns"]
        require(set(ns)==set(VER) and all(len(a)==8 and min(a)>0 for a in ns.values()),"round count")
        spreads={k:100*(max(x)-min(x))/median(x) for k,x in ns.items()}
        result[name]={}
        for k in VER:
            change=[100*(v/r-1) for r,v in zip(ns["S"],ns[k],strict=True)]
            m=median(change)
            direction="mixed"
            if abs(m)>max(spreads["S"],spreads[k]) and all(v*m>0 for v in change):
                direction="faster" if m<0 else "slower"
            result[name][k]=dict(changes=change,median_pct=m,direction=direction,spread_pct=spreads[k],
                                 median_ns=median(ns[k])/c["calls"],slowest_ns=max(ns[k])/c["calls"])
    return result


def time(folder):
    before=json.loads((folder/"inputs.json").read_bytes())
    require(before==files(folder), "changed benchmark")
    cpu=max(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{cpu})
    cases={}
    with (folder/"samples.tsv").open("x") as fp:
        for idx,order in enumerate(ORDERS):
            tasks=list(range(26))
            cut=(idx//2*7)%26
            tasks=tasks[cut:]+tasks[:cut]
            if idx&1:
                tasks.reverse()
            for key in order:
                result=subprocess.run([folder/key,str(idx)],text=True,capture_output=True,check=True)
                for pos,line in zip(tasks,result.stdout.splitlines(),strict=True):
                    fp.write(f"{idx}\t{key}\t{line}\n")
                    t,n,calls,first,last,ns=map(int,line.split())
                    require(t==pos and WIDTHS[t//2]==n, "task order")
                    case=cases.setdefault(label(t),dict(width=n,calls=calls,first=first,last=last,
                                                       ns={k:[] for k in VER}))
                    require((n,calls,first,last)==tuple(case[k] for k in ("width","calls","first","last")),
                            "different state",t,key)
                    case["ns"][key].append(ns)
                fp.flush()
    rows=dict(order=list(ORDERS),cpu=cpu,cases=cases,files=before,
              proof=json.loads((folder/"proof.json").read_bytes()),samples=digest(folder/"samples.tsv"))
    require(files(folder)==before,"fixture changed during measurement")
    report(rows)
    with (folder/"results.json").open("x") as fp:
        fp.write(json.dumps(rows,indent=1,sort_keys=True)+"\n")
    return rows


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("build","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--original",type=Path,default=Path("../../bootstrap/stellaris"))
    args=cli.parse_args()
    if args.action=="build":
        print(build(args.original,args.path))
    else:
        rows=time(args.path.resolve()) if args.action=="time" else json.loads(args.path.read_bytes())
        table=report(rows)
        for name,variants in table.items():
            print(name,round(variants["S"]["median_ns"],2),*(f'{k} {v["median_pct"]:+.2f}% {v["direction"]}'
                  for k,v in variants.items() if k!="S"))
