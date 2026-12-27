"""Short-key walks. Every operand of the resolved two-read comparator is still read."""
from argparse import ArgumentParser
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
from struct import pack
import subprocess

from elftools.elf.elffile import ELFFile

from patcher import angle_product
from verification.root_flow import require,take
from . import name_minimum as prior,name_parent as parent,name_short as old


HERE=Path(__file__).resolve().parent
SOURCES=[Path(__file__),HERE/"name_chain.S",HERE/"name_chain.cpp",HERE/"name-chain-plan.zh-CN.md"]
ORDER="OFPLS"
RUNS=[v for j in range(5) for shift in (ORDER[j:]+ORDER[:j],) for v in (shift,shift[::-1])]
ADDRESS={k:old.HOST+d for k,d in zip(ORDER,(0,128,384,640,896),strict=True)}
THUNK=old.HOST+0x500
START=0x10761d0
RETURN=old.CALL+5
HIT,MISS=0x1076230,0x1076240
FIELDS=("normal","failed","changed","published","next_fault","stack_diff","flags")
DIS=old.libc.length.DIS
SLOTS=("vector_key","vector_text","reload_key","reload_text","load_row","load_len","load_text")
SYMBOLS=(*SLOTS,"name_chain","next_entry","load_key","again","done","empty","exhausted","other")
PATTERN=("mov eax, 0xffffffff","bzhi eax, eax, edx","kmovd k2, eax")


def sources():
    return old.hashes()|{f.name:parent.digest(f) for f in SOURCES}


def digest(data):
    return old.digest(data)


def arm(folder,name):
    addr=ADDRESS[name]
    args=dict(P=["-DPRESERVE"],L=[],S=["-DSTAY"])[name]
    subprocess.run(["gcc",*args,"-c",HERE/"name_chain.S","-o","chain.o"],cwd=folder,check=True)
    subprocess.run(["ld","--build-id=none","-Ttext",hex(addr),"-o","chain","-e","name_chain",
                    "--defsym",f"old_return={RETURN:#x}","--defsym",f"generic_comparison={old.PLT:#x}",
                    "chain.o"],cwd=folder,check=True)
    elf=ELFFile(BytesIO((folder/"chain").read_bytes()))
    text,=(s for s in elf.iter_sections() if s["sh_flags"]&2 and s.data_size)
    require(text.name==".text" and text["sh_addr"]==addr and text["sh_flags"]==6 and
            text.data_size<=256 and elf["e_entry"]==addr,"binding")
    syms=elf.get_section_by_name(".symtab")
    positions={k:syms.get_symbol_by_name(k)[0]["st_value"] for k in SYMBOLS}
    return text.data(),positions


def check(name,blob,pos,first):
    start=ADDRESS[name]
    def at(p,*ops):
        seq=list(DIS.disasm(blob[p-start:p-start+len(ops)*15],p,count=len(ops)))
        actual=[(i.mnemonic+" "+i.op_str).strip() for i in seq]
        require(actual==list(ops),name,hex(p),actual,ops)
        return seq[-1].address+seq[-1].size
    def to(k):
        return hex(pos[k])
    stay=name=="S"
    require(start==pos["name_chain"],"begin")
    end=at(start,"cmp rbp, 0x20","ja "+to("other"),"jmp "+to("again"))
    require(end<=pos["next_entry"] and blob[end-start:pos["next_entry"]-start]==b"\xcc"*(pos["next_entry"]-end),
            "prefix gap")
    correction=[] if stay else ["lea rsp, [rsp + 8]"]
    restore=[] if stay else ["lea rsp, [rsp - 8]"]
    check_return=["cmp qword ptr [rsp], 0"] if name=="P" else []
    require(at(pos["next_entry"],*check_return,*correction,"add r12, 1","cmp rbx, r12",
               "je "+to("exhausted"))==pos["load_row"],"back edge")
    require(at(pos["load_row"],"mov r14, qword ptr [r13 + r12*8]")==pos["load_len"],"pointer")
    require(at(pos["load_len"],"mov rdx, qword ptr [r14 + 0x28]","mov r15, rdx","sub r15, rbp",
               "cmova rdx, rbp","test rdx, rdx","je "+to("empty"))==pos["load_text"],"length")
    require(at(pos["load_text"],"mov rdi, qword ptr [r14 + 0x20]")==pos["load_key"],"storage")
    here=at(pos["load_key"],f"mov rsi, qword ptr [rsp + {0x68 if stay else 0x60:#x}]")
    if name=="P":
        here=at(here,f"lea rax, [rip + {RETURN-here-7:#x}]","push rax")
    elif not stay:
        here=at(here,*restore)
    require(here==pos["again"] and at(here,*PATTERN)==pos["vector_key"] and
            blob[here-start:here-start+31]==first[10:41],"operand mask")
    require(pos["vector_text"]==pos["vector_key"]+6 and
            at(here+31,"test eax, eax","je "+to("done"),"bsf eax, eax")==pos["reload_key"],"mask check")
    require(at(pos["reload_key"],"movzx ecx, byte ptr [rsi + rax]")==pos["reload_text"] and
            at(pos["reload_text"],"movzx eax, byte ptr [rdi + rax]","sub eax, ecx",
               "jne "+to("next_entry"))==pos["done"],"reread")
    require(at(pos["done"],"ret")==pos["empty"] and at(pos["empty"],"xor eax, eax",*restore,"ret")==
            pos["exhausted"] and at(pos["exhausted"],"sub r12, 1",*restore,"ret")==pos["other"]
            and at(pos["other"],f"jmp {old.PLT:#x}")==start+len(blob),"return arms")


def assemble(folder):
    bodies,indices=old.assemble(folder)
    code={k:bodies[k] for k in "OF"}
    original=[0x1076200,0x1076205,0x1076218]
    positions={k:[ADDRESS[k]+x for x in [24,30,*indices[k][:2]]]+original for k in "OF"}
    failures={}
    locations={}
    for k in "PLS":
        part,loc=arm(folder,k)
        check(k,part,loc,bodies["O"])
        code[k]=part
        locations[k]=loc
        positions[k]=[loc[l] for l in SLOTS]
        rejected=[]
        for label,p in loc.items():
            corrupted=bytearray(part)
            corrupted[p-ADDRESS[k]]^=1
            try:
                check(k,corrupted,loc,bodies["O"])
            except ValueError:
                rejected.append(label)
        require(len(rejected)==len(SYMBOLS),"unobserved corruption",k,set(SYMBOLS)-set(rejected))
        failures[k]=sorted(rejected)
    block=bytearray(b"\xcc"*(THUNK-old.HOST))
    for k,b in code.items():
        i=ADDRESS[k]-old.HOST
        block[i:i+len(b)]=b
    return bytes(block),positions,locations,failures


def changed(raw,to):
    return raw[:old.CALL+1]+pack("<i",to-RETURN)+raw[RETURN:]


def signal_test(folder,raw,block,positions):
    # This harness uses a fixed dispatch thunk at the CALL. The parent
    # executes its real tests and branches until first match or exhaustion.
    words="constexpr uintptr_t starts[]={"+",".join(str(ADDRESS[k]) for k in ORDER)+"};\n"
    words+="constexpr uintptr_t positions[][7]={\n"
    words+="".join("{"+",".join(map(str,positions[k]))+"},\n" for k in ORDER)+"};\n"
    (folder/"positions.h").write_text(words)
    loop=changed(raw,THUNK)[START:HIT]
    (folder/"loop.bin").write_bytes(loop)
    (folder/"table.bin").write_bytes(block)
    stubs="""
.section .loop,"ax",@progbits
.globl first_item
first_item=.+48
.incbin "loop.bin"
ud2
.balign 16,0xcc
ud2
.section .bodies,"ax",@progbits
.incbin "table.bin"
jmp *selected(%rip)
.section .longer,"ax",@progbits
jmp .-0x2023e0
.section .note.GNU-stack,"",@progbits
"""
    (folder/"observe.S").write_text(stubs)
    sections=[f"-Wl,--section-start=.{name}={pc:#x}" for name,pc in
              (("loop",START),("bodies",old.HOST),("longer",old.PLT))]
    subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-fno-pie","-no-pie",
                    "-Wl,--build-id=none",*sections,"-I.",HERE/"name_chain.cpp","observe.S","-o","observe"],
                   check=True,cwd=folder)
    data=(folder/"observe").read_bytes()
    elf=ELFFile(BytesIO(data))
    def load(pc,n):
        f,=elf.address_offsets(pc,n)
        return data[f:f+n]
    require(load(START,len(loop))==loop and load(old.HOST,len(block))==block and
            load(HIT,2)==load(MISS,2)==b"\x0f\x0b" and
            list(DIS.disasm(load(old.PLT,5),old.PLT))[0].op_str==hex(old.HOST),"observation layouts")
    answers=subprocess.check_output([folder/"observe"],text=True,cwd=folder)
    stats={}
    for name,row in zip(ORDER,answers.splitlines(),strict=True):
        values=dict(zip(FIELDS,map(int,row.split()),strict=True))
        require(values==dict(normal=18080,failed=2112,changed=2112,published=1056,next_fault=96,
                             stack_diff=96 if name=="S" else 0,flags=0),"wrong counts",name,values)
        stats[name]=values
    return stats


def binaries(folder):
    return {k:parent.digest(folder/k) for k in (*ORDER,"observe","shapes.inc")}


def prepare(folder,stock,trial):
    require(__debug__ and not folder.exists(),"need fresh directory")
    raw=stock.read_bytes()
    candidate=trial.read_bytes()
    first,last=parent.NATIVE["lookup"]
    require(digest(raw)==parent.ORIGINAL and digest(candidate)==angle_product.PRODUCT and
            raw[first:last]==candidate[first:last],"unexpected game")
    old.libc.length.original_loop(raw)
    binding=old.libc.binding(raw)
    require(int(binding["plt"],16)==old.PLT,"different comparison stub")
    folder.mkdir(mode=0o700,parents=True)
    parent.inputs(folder)
    block,positions,loc,mutations=assemble(folder)
    stats=signal_test(folder,raw,block,positions)
    print(stats,flush=True)
    control=None
    common=None
    for k in ORDER:
        source=raw if k=="O" else changed(raw,ADDRESS[k])
        fields=parent.native(source,folder,k,stable_object=True,comparison=(old.HOST,block))
        prior.checked(folder,k)
        data=(folder/k).read_bytes()
        elf=ELFFile(BytesIO(data))
        at,=elf.address_offsets(old.CALL,5)
        if k=="O":
            control=data
            common=fields
        require(common==fields and control[:at]+source[old.CALL:RETURN]+control[at+5:]==data,
                "additional difference",k)
    info=dict(cpu=prior.CPU,stock=digest(raw),motion=digest(candidate),binding=binding,block=digest(block),
              locations=loc,positions=positions,signals=stats,negative=mutations,common=common,
              sources=sources(),files=binaries(folder))
    (folder/"inputs.json").write_bytes(parent.blob(info))
    print("ready",digest(parent.blob(info)))


def review(data):
    meta=data["inputs"]
    require(meta["sources"]==sources() and meta["cpu"]==31 and meta["stock"]==parent.ORIGINAL and
            meta["motion"]==angle_product.PRODUCT and set(meta["signals"])==set(ORDER) and
            data["order"]==RUNS and len(data["runs"])==50,"invalid controls")
    values={k:{key:[] for key in ORDER} for k in parent.TASKS}
    for index,r in enumerate(data["runs"]):
        i,j=divmod(index,len(ORDER))
        key=RUNS[i][j]
        require((r["round"],r["key"])==(i,key),"changed order")
        for q,line in zip(prior.tasks(i),r["tasks"],strict=True):
            k,reps,result,visited,ns=line
            require(q==k and (result,visited)==parent.EXPECTED[k] and
                    reps==(8192 if 5<=k<=10 and k!=7 else 512) and type(ns) is int and ns>0,"unmatched")
            values[parent.TASKS[k]][key].append(ns/reps)
    rows={}
    for task,times in values.items():
        row=rows[task]={}
        for k,v in times.items():
            require(len(v)==len(RUNS),"incomplete")
            row[k]=dict(median=median(v),worst=max(v),spread=100*(max(v)-min(v))/median(v))
        for b in "OF":
            for k in ORDER[1:]:
                if k!=b:
                    row[b+k]=old.compare(times[b],times[k])
    candidates={}
    for k in "PLS":
        signal=meta["signals"][k]
        candidates[k]=dict(main=all(rows[t]["O"+k]["direction"]=="faster" for t in ("none","scattered")),
                           warning=any(v["O"+k]["warning"] for v in rows.values()),
                           changed_stack=signal["stack_diff"],flags=signal["flags"])
    return rows,candidates


def display(data):
    rows,candidates=review(data)
    for name,r in rows.items():
        print(name,*(round(r[k]["median"],1) for k in ORDER),
              *(f"{k} {r[k]['median']:+.1f}% {r[k]['slower']} {r[k]['direction']}"
                for k in ("OF","OP","OL","OS","FP","FL","FS")))
    print(candidates)


def time(folder,second):
    a,b=[(f/"inputs.json").read_bytes() for f in (folder,second)]
    require(__debug__ and folder!=second and a==b,"independent builds")
    info=json.loads(a)
    require(info["files"]==binaries(folder)==binaries(second) and info["sources"]==sources(),"invalid files")
    os.sched_setaffinity(0,{prior.CPU})
    require(os.sched_getaffinity(0)=={31},"CPU")
    data=dict(order=RUNS,inputs=info,runs=[])
    with (folder/"runs.jsonl").open("x") as log:
        for i,order in enumerate(RUNS):
            for k in order:
                raw=subprocess.check_output([folder/k,str(i)],text=True)
                record=dict(round=i,key=k,tasks=[list(map(int,line.split())) for line in raw.splitlines()])
                data["runs"].append(record)
                print(json.dumps(record,separators=(",",":")),file=log,flush=True)
            print(i+1,order,flush=True)
    require(info["files"]==binaries(folder)==binaries(second),"programs changed")
    (folder/"times.json").write_bytes(parent.blob(data))
    display(data)


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("action",choices=("prepare","time","report"))
    cli.add_argument("folder",type=Path)
    cli.add_argument("--other",type=Path)
    cli.add_argument("--stock",type=Path,default=Path("../../bootstrap/stellaris"))
    cli.add_argument("--trial",type=Path,default=Path("../build/static-recompile/candidates/v28m/stellaris"))
    options=cli.parse_args()
    if options.action=="prepare":
        prepare(options.folder.resolve(),options.stock,options.trial)
    elif options.action=="time":
        time(options.folder.resolve(),options.other.resolve())
    else:
        display(json.loads(options.folder.read_bytes()))
