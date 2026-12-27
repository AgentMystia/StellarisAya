"""Measure the complete original copy with one or both straight-line insertion paths."""
from argparse import ArgumentParser
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from patcher import build
from verification import insert_layout as layout
from verification.root_flow import require
from . import copy_parent as base


NAMES="OMKTBR"
ORDERS=[v for i in range(6) for q in (NAMES[i:]+NAMES[:i],) for v in (q,q[::-1])]
LABELS="KTB"
PAIRS=tuple((k,x) for k in "OMR" for x in LABELS)
PLAN=Path(__file__).with_name("insert-layout-plan.zh-CN.md")
PROOF=PLAN.parents[1]/"evidence/insert-layout.json"
CONTROL=PLAN.with_name("copy-parent.json")
BASE_BUILD=base.executable


def materials():
    return {p.name:build.digest(p.read_bytes()) for p in (PLAN,PROOF,CONTROL,Path(__file__),Path(layout.__file__))}


def executable(folder,input_path,identity):
    """Relink experimental programs only. Verify all code bytes at final inspection."""
    result=BASE_BUILD(folder,input_path,identity)
    if folder.name not in LABELS:
        return result
    raw=input_path.read_bytes()
    helper=raw[layout.AUX:layout.LIMIT]
    require(build.digest(helper)==json.loads(PROOF.read_bytes())["variants"][folder.name]["helper"],
            "different auxiliary region")
    (folder/"helpers.bin").write_bytes(helper)
    (folder/"hot.S").write_text('.section .hot,"ax",@progbits\n.incbin "helpers.bin"\n'
                                '.section .note.GNU-stack,"",@progbits\n')
    subprocess.run(["gcc","-c","hot.S","-o","hot.o"],cwd=folder,check=True)
    flags=[f"-Wl,--section-start=.{k}={v:#x}" for k,v in
           (("copy",base.START),("table",base.TABLE),("hot",layout.AUX))]
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-fno-pie","-no-pie",
                    "-Wl,--build-id=none",*flags,base.SOURCE,"layout.o","hot.o","-o","test"],cwd=folder,check=True)
    data=(folder/"test").read_bytes()
    elf=ELFFile(BytesIO(data))
    regions=result["regions"]|{hex(layout.AUX):build.digest(helper)}
    for section,pc,n in ((".copy",base.START,base.END-base.START),(".hot",layout.AUX,len(helper))):
        offset,=elf.address_offsets(pc,n)
        part=elf.get_section_by_name(section)
        require(part["sh_flags"]==6 and part["sh_addr"]==pc and part.data()==data[offset:offset+n]
                and build.digest(part.data())==regions[hex(pc)],"changed code",section)
    table=elf.get_section_by_name(".table")
    require(table["sh_addr"]==base.TABLE and table["sh_flags"]==3 and table.data()==bytes(8),"table")
    require(all(build.digest(elf.get_section_by_name(k).data())==v for k,v in result["common"].items()),
            "changed harness")
    return result|dict(regions=regions,program=build.digest(data))


def identities():
    return base.LABELS|{k:d["image"] for k,d in json.loads(PROOF.read_bytes())["variants"].items()}


def prepare(folder,stock,products):
    roots=dict(O=stock,M=products/"v28m/stellaris",R=products/"v9/stellaris")
    proof=json.loads(PROOF.read_bytes())
    m=roots["M"].read_bytes()
    require(proof["stock"]==build.digest(stock.read_bytes()) and proof["motion"]==build.digest(m),
            "changed identities")
    with TemporaryDirectory(dir=folder.parent) as tmp:
        paths=dict(roots)
        for k in LABELS:
            raw=layout.local(m,k)
            require(len(layout.mapping(m,raw,k))==proof["variants"][k]["instructions"],"code positions")
            f=Path(tmp)/(k+".input")
            f.write_bytes(raw)
            f.chmod(0o400)
            paths[k]=f
        with patch.object(base,"executable",executable):
            data=base.prepare(folder,{k:paths[k] for k in NAMES},identities())
    original=json.loads(CONTROL.read_bytes())["inputs"]
    require(data["spec"]==original["spec"] and all(data["programs"][k]==original["programs"][k]
            for k in "OMR") and len({r["program"] for r in data["programs"].values()})==6,"controls")
    base.save(folder/"receipt.json",materials())


def summary(data):
    require(data["materials"]==materials(),"provenance")
    original=json.loads(CONTROL.read_bytes())["inputs"]["programs"]
    programs=data["inputs"]["programs"]
    require(all(programs[k]==original[k] for k in original) and
            all(a["common"]==original["O"]["common"] and a["ordered"]==original["O"]["ordered"]
                for a in programs.values()),"different control or output")
    rows=base.summary(data,ORDERS,PAIRS,identities())
    principal=("100000/all/203","100000/mixed/203")
    report={}
    for k in LABELS:
        checked={}
        for ref in "OMR":
            rates={n:v["compare"][k+"/"+ref] for n,v in rows.items()}
            checked[ref]=dict(counts=dict(Counter(v["direction"] for v in rates.values())),
                              warnings=sum(v["slower"]>=11 for v in rates.values()),
                              main={n:rates[n] for n in principal})
        accept=all(not checked[k]["counts"].get("slower") and all(v["direction"]=="faster" for v in
                       checked[k]["main"].values()) for k in "OM")
        report[k]=dict(summary=checked,advances=accept)
    return rows,report


def display(data):
    rows,results=summary(data)
    for name,r in results.items():
        print(name,"advance",r["advances"])
        for ref,c in r["summary"].items():
            print(name,ref,c["counts"],"warnings",c["warnings"],
                  *(round(i["median_pct"],3) for i in c["main"].values()))
    for n,k in ((1,"all"),(47,"all"),(203,"all"),(203,"mixed"),(337,"all"),(337,"flag_zero")):
        for factor in (100000,200000):
            name=f"{factor}/{k}/{n}"
            print(name,*(round(rows[name]["typical"][key],3) for key in NAMES))


def time(folder,other):
    a,b=((p/"receipt.json").read_bytes() for p in (folder,other))
    require(a==b and json.loads(a)==materials(),"different inputs")
    result=base.run(folder,other,ORDERS)|dict(materials=json.loads(a))
    with (folder/"result.json").open("x") as f:
        print(json.dumps(result,separators=(",",":"),sort_keys=True),file=f)
    display(result)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("prepare","time","report"))
    parser.add_argument("path",type=Path)
    parser.add_argument("--other",type=Path)
    parser.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    parser.add_argument("--products",type=Path,default=Path("../build/static-recompile/candidates"))
    args=parser.parse_args()
    if args.action=="prepare":
        prepare(args.path.resolve(),args.stock,args.products)
    elif args.action=="time":
        time(args.path.resolve(),args.other.resolve())
    else:
        display(json.loads(args.path.read_bytes()))
