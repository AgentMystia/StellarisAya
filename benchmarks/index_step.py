"""Measure the four checked index getters in a single identical CPU harness."""
from argparse import ArgumentParser
from io import BytesIO
import json
from pathlib import Path
import subprocess
from elftools.elf.elffile import ELFFile

from patcher import build
from patcher.index_step import GETTERS,LENGTH,IDENTITY,assemble
from verification.index_step import slots,verify
from verification.root_flow import require
from .parent_calls import Experiment


HERE=Path(__file__).resolve().parent
PLAN=HERE/"index-step-plan.zh-CN.md"
SOURCE=HERE/"index_step.cpp"
PROOF=HERE.parent/"evidence/index-step.json"
KINDS=("cached","cached_wrong","null_database","bounds","generation","empty","entry",
       "stride2","stride14","stride126","random","wrong_kind","alternating","stale_mix","shuffled")
BASES=tuple(str(row[0]) for row in GETTERS)+("mixed",)
TRIAL=Experiment(("O","N","E"),tuple(k+"/"+s for k in BASES for s in KINDS),
                 (SOURCE,PLAN,PROOF,Path(__file__)),12,11,512*1024)


def prepare(source,folder):
    require(not folder.exists(),"use a fresh directory")
    raw=source.read_bytes()
    require(json.loads(json.dumps(verify(raw)))==json.loads(PROOF.read_bytes()),"different instruction proof")
    sites=[slots(raw,pc) for _,_,pc,_ in GETTERS]
    addresses=sorted(p for x in sites for p in x)
    lo,hi=addresses[0]&-4096,(addresses[-1]+8+4095)&-4096
    require(max(addresses)<hi and all(a+8<=b for a,b in zip(addresses,addresses[1:])),"globals overlap")
    header=""
    def add(key,values):
        nonlocal header
        header+=f"constexpr unsigned {key}[]={{"+",".join(map(str,values))+"};\n"
    add("scope_type",(t for t,*_ in GETTERS))
    add("field_offset",(r[3] for r in GETTERS))
    add("table_slot",(a-lo for a,b in sites))
    add("empty_slot",(b-lo for a,b in sites))
    folder.mkdir(parents=True,mode=0o700)
    (folder/"getters.h").write_text(header)
    shared=set()
    for key in TRIAL.versions:
        image=assemble(raw,key)
        lines=[]
        flags=[]
        for j,(_,start,_,_) in enumerate(GETTERS):
            name=f"{key}.{j}"
            (folder/name).write_bytes(image[start:start+LENGTH])
            lines.extend([f'.section .getter_{j},"ax",@progbits',f".global read_{j}",f"read_{j}:",
                          f'.incbin "{name}"'])
            flags.append(f"-Wl,--section-start=.getter_{j}={start:#x}")
        lines.extend(['.section .slots,"aw",@nobits',".global storage","storage:",f".zero {hi-lo}",
                      '.section .note.GNU-stack,"",@progbits'])
        flags.append(f"-Wl,--section-start=.slots={lo:#x}")
        (folder/(key+".S")).write_text("\n".join(lines)+"\n")
        subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-no-pie",
                        "-Wl,--build-id=none","-I.",*flags,SOURCE,key+".S","-o",key],cwd=folder,check=True)
        output=(folder/key).read_bytes()
        elf=ELFFile(BytesIO(output))
        same=bytearray(output)
        for j,(_,start,pc,_) in enumerate(GETTERS):
            s=elf.get_section_by_name(".getter_"+str(j))
            require(s["sh_addr"]==start and s.data()==image[start:start+LENGTH],"different routine")
            at=s["sh_offset"]+pc-start
            same[at:at+2]=raw[pc:pc+2]
        s=elf.get_section_by_name(".slots")
        require(s["sh_type"]=="SHT_NOBITS" and s["sh_addr"]==lo and s["sh_size"]==hi-lo,"wrong slots")
        shared.add(build.digest(same))
    require(len(shared)==1,"changed fixture")
    return TRIAL.prepare(folder,shared.pop(),dict(images=IDENTITY,header=build.digest(header.encode())))


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stage",choices=("build","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--cpu",type=int,default=31)
    args=cli.parse_args()
    path=args.path.resolve()
    if args.stage=="build":
        result=prepare(args.stock,path)
        print(len(result["answers"]),result["shared"])
    elif args.stage=="time":
        TRIAL.describe(TRIAL.measure(path,args.cpu))
    else:
        TRIAL.describe(json.loads(path.read_bytes()))
