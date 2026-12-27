"""Check the full wrapper, then measure the profile branch separately."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess

from elftools.elf.elffile import ELFFile
from verification import wrapper as vm
from verification.root_flow import require

HERE=Path(__file__).resolve().parent
PLAN=HERE/"wrapper-plan.zh-CN.md"
ORDERS=("OJPB","BPJO","JPBO","OBPJ","PBOJ","JOBP","BOJP","PJOB")
TASKS=("true","false","type","failed","profile_pass","profile_fail","toggle","mixed",
       "all32","stop8","profile32")
NATIVE={"wrapper":(vm.ENTRY,0x1248fcf), "all":(0x124ae10,0x124af47),
        "zero_mask":(0x2d841d0,0x2d841d3), "mask_test":(0x1038ee0,0x1038efe),
        "validator":(0x1249a50,0x1249b9c), "boolean_body":(0x2d83ec0,0x2d83ec7),
        "type_body":(0x2e32ac0,0x2e32acf)}
ADAPTERS={0x354a610:"profile_label",0x801f30:"profile_memory",0x349dab0:"profile_begin",
          0x349ea80:"profile_end",0x800400:"profile_release"}


def digest(data):
    return sha256(data).hexdigest()


def encode(x):
    return (json.dumps(x,sort_keys=True,indent=1)+"\n").encode()


def hashes(root):
    return {p:digest((root/p).read_bytes()) for p in (*vm.ORDER,"proof.json")}|dict(
        source=digest((HERE/"wrapper.cpp").read_bytes()),plan=digest(PLAN.read_bytes()))


def link(key,image,root):
    code,layout=[],{}
    def section(k,pc,assembly,flags="ax"):
        layout[k]=pc
        code.append(f'.section .name_{k},"{flags}",@progbits\n.global {k}\n{k}:\n{assembly}')
    for k,(a,b) in NATIVE.items():
        name=f"{key}-{k}.bin"
        (root/name).write_bytes(image[a:b])
        section(k,a,f'.incbin "{name}"')
    for address,k in ADAPTERS.items():
        section("local_"+k,address,"jmp "+k)
    section("profiling",0x551b2c0,".byte 0","aw")
    code.append('.section .note.GNU-stack,"",@progbits')
    (root/f"{key}.S").write_text("\n".join(code)+"\n")
    subprocess.run(["g++","-O2","-Wall","-Wextra","-Werror","-std=c++20","-fno-pie","-no-pie",
                    "-Wl,--build-id=none",*(f"-Wl,--section-start=.name_{k}={pc:#x}" for k,pc in layout.items()),
                    HERE/"wrapper.cpp",f"{key}.S","-o",key],cwd=root,check=True)
    elf=ELFFile(BytesIO((root/key).read_bytes()))
    for k,pc in layout.items():
        s=elf.get_section_by_name(".name_"+k)
        require(s["sh_addr"]==pc and any(p["p_type"]=="PT_LOAD" and p.section_in_segment(s)
                and p["p_flags"]==(6 if k=="profiling" else 5) for p in elf.iter_segments()),
                "mapping",key,k)
        if k in NATIVE:
            a,b=NATIVE[k]
            require(s.data()==image[a:b],"unexpected change",key,k)
    subprocess.run([root/key,"check"],check=True)
    return {k:digest(elf.get_section_by_name(k).data()) for k in
            (".text",".rodata",*(".name_"+name for name in layout if name!="wrapper"))}


def build(source,root):
    raw=source.read_bytes()
    images={k:vm.build(raw,k) for k in vm.ORDER}
    proof=vm.verify(raw,images)
    root.mkdir(mode=0o700,parents=True)
    for key,image in images.items():
        result=link(key,image,root)
        require(proof.setdefault("common",result)==result,"unequal parents",key)
    (root/"proof.json").write_bytes(encode(proof))
    (root/"inputs.json").write_bytes(encode(hashes(root)))
    return proof["differential"]


def summarize(report):
    require(report["order"]==list(ORDERS) and report["files"]["plan"]==digest(PLAN.read_bytes())
            and set(report["cases"])==set(TASKS),"plan or coverage")
    results={}
    for idx,label in enumerate(TASKS):
        sample=report["cases"][label]
        n=131072//(32 if idx in (8,10) else 8 if idx==9 else 1)
        total=0 if idx in (1,3,5,9) else n//2 if idx==7 else n
        calls=131072 if idx in (4,5,10) else 65536 if idx==6 else 0
        require((sample["count"],sample["out"],sample["profile"])==(n,total,calls),"different work",label)
        v=sample["ns"]
        require(set(v)==set(vm.ORDER) and all(len(row)==8 and min(row)>0 for row in v.values()),
                "incomplete pairs")
        spread={k:100*(max(x)-min(x))/median(x) for k,x in v.items()}
        rows=results[label]={}
        for k,x in v.items():
            d=[100*(m/b-1) for m,b in zip(x,v["O"],strict=True)]
            center=median(d)
            direction="mixed"
            if all(t*center>0 for t in d) and abs(center)>max(spread[k],spread["O"]):
                direction="faster" if center<0 else "slower"
            rows[k]=dict(changes=d,median_pct=center,spread=spread[k],direction=direction,
                         median_ns=median(x)/n,slowest_ns=max(x)/n)
    return results


def time(root):
    before=json.loads((root/"inputs.json").read_bytes())
    require(hashes(root)==before,"different fixtures")
    cpu=max(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{cpu})
    cases={}
    with (root/"samples.tsv").open("x") as f:
        for rnd,order in enumerate(ORDERS):
            tasks=[(i+3*(rnd//2))%len(TASKS) for i in range(len(TASKS))]
            if rnd%2:
                tasks.reverse()
            for key in order:
                p=subprocess.run([root/key,str(rnd)],text=True,capture_output=True,check=True)
                for expected,line in zip(tasks,p.stdout.splitlines(),strict=True):
                    f.write(f"{rnd}\t{key}\t{line}\n")
                    i,n,result,calls,elapsed=map(int,line.split())
                    require(i==expected,"incorrect task order")
                    record=cases.setdefault(TASKS[i],dict(count=n,out=result,profile=calls,
                                                          ns={k:[] for k in vm.ORDER}))
                    require([n,result,calls]==[record[k] for k in ("count","out","profile")],
                            "outcome mismatch")
                    record["ns"][key].append(elapsed)
                f.flush()
    data=dict(files=hashes(root),cpu=cpu,order=list(ORDERS),cases=cases,
              samples=digest((root/"samples.tsv").read_bytes()))
    require(before==data["files"],"fixture changed")
    summarize(data)
    with (root/"results.json").open("xb") as f:
        f.write(encode(data))
    return data


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("build","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--original",type=Path,default=Path("../../bootstrap/stellaris"))
    a=cli.parse_args()
    if a.action=="build":
        print(build(a.original,a.path.resolve()))
    else:
        runs=time(a.path.resolve()) if a.action=="time" else json.loads(a.path.read_bytes())
        for label,rows in summarize(runs).items():
            print(label,f"{rows['O']['median_ns']:.3f}",*(f"{k} {rows[k]['median_pct']:+.2f}% {rows[k]['direction']}"
                                                           for k in "JPB"))
