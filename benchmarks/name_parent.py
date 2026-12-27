"""CPU timings of the native name-lookup parent under a stable, synthetic table."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from patcher import ORIGINAL, NAME_LENGTH, inplace, refined
from verification import length_refinement, name_walk
from verification.root_flow import require

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
META=ROOT/"evidence/name-shapes.json"
PLAN=HERE/"name-parent-plan.zh-CN.md"
ORDER=["SNWH","HWNS","NWHS","SHWN","WHSN","NSHW","HSNW","WNSH"]
IMAGES=dict(S=ORIGINAL,N=NAME_LENGTH,
            W="06a0644e02eda9ab241de33bfb7c7a3ad53922fa541dc8a107b8d1902d0fb461",
            H="f79dd9c56923ae1bf7ceae8be1501a3523a8df046c8e0659cd1ad8a9ae91a008")
TASKS=("none","first_member","last_member","scattered","absent","first_row","empty",
       "long_prefix","disabled_duplicate","two_rows","short_prefix","middle_member")
EXPECTED=((4,4),(0,1),(3,4),(4,4),(4,4),(0,1),(4,4),(4,4),(4,4),(4,4),(4,4),(2,3))
NATIVE={
    "lookup":(0x1076110,0x10762d3),
    "invalid":(0xa34fe0,0xa34fe3),
    "valid":(0x118e730,0x118e738),
    "member":(0x1a3d020,0x1a3d02c),
    "member_loop":(0x11ef520,0x11ef55c),
}
ADAPTERS={0x8023e0:"bcmp@PLT",0xb35b00:"translate",0xb32940:"key_id",
          0x34b0220:"begin_label",0x34b1c80:"append_label",0x34a1470:"end_label"}


def blob(item):
    return (json.dumps(item,sort_keys=True,indent=1)+"\n").encode()


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def original_fragments(raw, version):
    if version=="S":
        return raw
    with tempfile.TemporaryDirectory() as tmp:
        folder=Path(tmp)
        if version=="N":
            refined.make(folder,raw,["length"])
            image=(folder/"stellaris").read_bytes()
            length_refinement.instruction_contract(raw,image)
        else:
            flags=["-DPREFIX_EIGHT"] if version=="H" else []
            pieces=inplace.compile_blocks(folder,["names"],flags=flags)
            image=inplace.replace(raw,pieces)[0]
    require(sha256(image).hexdigest()==IMAGES[version],"unknown name product")
    require(image[:name_walk.SITE]==raw[:name_walk.SITE] and
            image[name_walk.HIT:]==raw[name_walk.HIT:],"additional edit")
    return image


def inputs(folder):
    meta=json.loads(META.read_bytes())
    file=ROOT.parent/"build/static-recompile/live"/meta["tag"]/"static-comparisons.json"
    record=json.loads(file.read_bytes())
    fingerprint=sha256(json.dumps(record,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    rows=record["rows"]
    require(fingerprint==meta["comparisons"] and meta["image"]==ORIGINAL and
            [q["length"] for q in meta["queries"]]==record["queries"] and
            meta["rows"]==len(rows)==3320,"different measurement")
    for row in rows:
        require(len(row)==5 and all(type(n) is int and 0<=n<=255 for n in row), "bad row")
    code="constexpr unsigned row_count = 3320;\nconstexpr unsigned char shapes[row_count][5]={\n"
    code+="".join("{"+",".join(map(str,row))+"},\n" for row in rows)+"};\n"
    (folder/"shapes.inc").write_text(code)


def native(image, folder, version, *, stable_object=False, comparison=None):
    # Standard symbol linkage is used for the four helpers and libc. Keep
    # the parent function and the original two validity methods intact.
    code=[]
    adapters=ADAPTERS.copy()
    if comparison is not None:
        address,body=comparison
        adapters[0x8023e0]="host_comparison"
    sections={}
    def add(name, pos, asm, flags="ax"):
        sections[name]=pos
        code.append(f'.section .fixture_{name},"{flags}",@progbits\n.global {name}\n{name}:\n{asm}\n')
    for name,(a,b) in NATIVE.items():
        piece=f"{version}-{name}.bin"
        (folder/piece).write_bytes(image[a:b])
        add(name,a,f'.incbin "{piece}"')
    if comparison is not None:
        (folder/"host.bin").write_bytes(body)
        add("host_comparison",address,'.incbin "host.bin"')
    for addr,symbol in adapters.items():
        add(f"helper_{addr:x}",addr,f"jmp {symbol}")
    add("label_prefix",0x389804c,'.asciz "'+"a"*21+'"',"a")
    add("lookup_db",0x4ac4f28,".quad 0","aw")
    add("null_object",0x4ac2f70,".quad 0","aw")
    add("keys",0x4ae9480,".quad key_array\n.long 4,4\n.quad 0\n.byte 1\nkey_array: .byte 0,1,2,3","aw")
    code.append('.section .note.GNU-stack,"",@progbits\n')
    (folder/f"{version}.S").write_text("\n".join(code))
    unit=version+".S"
    if stable_object:
        # The local key_array symbol makes ld add the assembler object's
        # filename to .strtab. Keep that name stable across separate builds.
        subprocess.run(["gcc","-c",unit,"-o","lookup.o"],cwd=folder,check=True)
        unit="lookup.o"
    subprocess.run(["g++","-std=c++20","-O2","-fno-pie","-no-pie","-Wall","-Wextra","-Werror",
                    "-I.","-Wl,--build-id=none",*(f"-Wl,--section-start=.fixture_{k}={v:#x}"
                          for k,v in sections.items()),HERE/"name_parent.cpp",unit,"-o",version],
                   cwd=folder,check=True)
    elf=ELFFile(BytesIO((folder/version).read_bytes()))
    for name,pos in sections.items():
        s=elf.get_section_by_name(".fixture_"+name)
        require(s["sh_addr"]==pos and any(seg["p_type"]=="PT_LOAD" and seg.section_in_segment(s)
                and seg["p_flags"]==({2:4,3:6,6:5}[s["sh_flags"]]) for seg in elf.iter_segments()),
                "changed fixture mapping",name)
        if name in NATIVE:
            a,b=NATIVE[name]
            require(s.data()==image[a:b],"nonidentical function",name)
        if name=="host_comparison":
            require(s.data()==body,"nonidentical comparison")
    return {s:sha256(elf.get_section_by_name(s).data()).hexdigest() for s in
            (".text",".rodata",*(".fixture_"+k for k in sections if k!="lookup"))}


def files(folder):
    return {k:digest(folder/k) for k in (*IMAGES,"proof.json","shapes.inc")}|dict(
            plan=digest(PLAN),meta=digest(META),runner=digest(HERE/"name_parent.cpp"))


def build(stock, folder):
    raw=stock.read_bytes()
    require(sha256(raw).hexdigest()==ORIGINAL,"original image")
    folder.mkdir(mode=0o700,parents=True)
    inputs(folder)
    common=None
    proofs={}
    for key in IMAGES:
        image=original_fragments(raw,key)
        current=native(image,folder,key)
        require(common is None or common==current,"different common code")
        common=current
        expected=[(i,*task) for i,task in enumerate(EXPECTED)]
        done=subprocess.run([folder/key,"check"],capture_output=True,text=True,check=True)
        require([tuple(map(int,row.split())) for row in done.stdout.splitlines()]==expected,
                "unmeasured parent check",key)
        if key in ("W","H"):
            proofs[key]=name_walk.verify(raw,image,prefix=key=="H")
    (folder/"proof.json").write_bytes(blob(dict(images=IMAGES,common=common,proofs=proofs)))
    (folder/"inputs.json").write_bytes(blob(files(folder)))
    return {name:r["differential"] for name,r in proofs.items()}


def summarize(runs):
    require(runs["order"]==ORDER and runs["images"]==IMAGES and runs["files"]["plan"]==digest(PLAN)
            and runs["files"]["meta"]==digest(META) and set(runs["cases"])==set(TASKS),
            "unplanned samples")
    table={}
    for i,name in enumerate(TASKS):
        case=runs["cases"][name]
        calls=case["calls"]
        require((case["result"],case["visited"])==EXPECTED[i] and
                calls==(8192 if 5<=i<=10 and i!=7 else 512), "unmatched task",name)
        ns=case["ns"]
        require(set(ns)==set(IMAGES) and all(len(times)==len(ORDER) and min(times)>0
                for times in ns.values()),"missing sample",name)
        rows=table[name]={}
        for k,times in ns.items():
            rows[k]=dict(median_ns=median(times)/calls,slowest_ns=max(times)/calls,
                         spread_pct=100*(max(times)-min(times))/median(times))
        for control in ("S","N","W"):
            for key in set(ns)-{control}:
                changes=[100*(c/b-1) for b,c in zip(ns[control],ns[key],strict=True)]
                m=median(changes)
                limit=max(rows[v]["spread_pct"] for v in (control,key))
                direction="mixed"
                if abs(m)>limit and all(x*m>0 for x in changes):
                    direction="faster" if m<0 else "slower"
                rows[key][control]=dict(changes=changes,median_pct=m,direction=direction)
    return table


def time(folder):
    before=json.loads((folder/"inputs.json").read_bytes())
    require(files(folder)==before,"different inputs")
    cpu=max(os.sched_getaffinity(0))
    os.sched_setaffinity(0,{cpu})
    cases={}
    with (folder/"samples.tsv").open("x") as f:
        for idx,order in enumerate(ORDER):
            tasks=[(j+idx//2*5)%12 for j in range(12)]
            if idx&1:
                tasks.reverse()
            for key in order:
                p=subprocess.run([folder/key,str(idx)],check=True,capture_output=True,text=True)
                for expected,row in zip(tasks,p.stdout.splitlines(),strict=True):
                    f.write(f"{idx}\t{key}\t{row}\n")
                    t,calls,result,visited,ns=map(int,row.split())
                    require(expected==t and (result,visited)==EXPECTED[t],"result or task order",t)
                    case=cases.setdefault(TASKS[t],dict(calls=calls,result=result,visited=visited,
                                                       ns={k:[] for k in IMAGES}))
                    require(calls==case["calls"],"different work")
                    case["ns"][key].append(ns)
                f.flush()
    runs=dict(files=files(folder),images=IMAGES,cpu=cpu,order=ORDER,cases=cases,samples=digest(folder/"samples.tsv"))
    require(before==runs["files"],"changed fixture")
    summarize(runs)
    with (folder/"results.json").open("xb") as f:
        f.write(blob(runs))
    return runs


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("build","time","report"))
    cli.add_argument("path",type=Path)
    cli.add_argument("--original",type=Path,default=Path("../../bootstrap/stellaris"))
    args=cli.parse_args()
    if args.action=="build":
        print(build(args.original,args.path.resolve()))
    else:
        data=time(args.path.resolve()) if args.action=="time" else json.loads(args.path.read_bytes())
        for case,rows in summarize(data).items():
            print(case,*(int(rows[k]["median_ns"]) for k in "SNWH"),
                  *(f"{k}/N {rows[k]['N']['median_pct']:+.2f}% {rows[k]['N']['direction']}" for k in "WH"))
