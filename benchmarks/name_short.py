"""Measure a local 32-byte name comparator preserving the original operand reads."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
from statistics import median
from struct import pack
import subprocess

from elftools.elf.elffile import ELFFile

from . import name_parent as parent,name_minimum as prior
from verification import name_exact as libc
from verification.root_flow import require,take


ORDER="ODFBT"
RUNS=[k for i in range(5) for word in (ORDER[i:]+ORDER[:i],) for k in (word,word[::-1])]
HOST=prior.HOST
FAST=HOST+128
PLT=0x8023e0
CALL=0x1076221
OPTIONS={"D":"DIRECT","F":"FALLTHROUGH","B":"LOW_BIT","T":"TRAILING"}
HERE=Path(__file__).resolve().parent
ASM=HERE/"name_short.S"
CHECK=HERE/"name_short.cpp"
PLAN=HERE/"name-short-plan.zh-CN.md"
FIELDS=("normal","first_faults","rereads","flag_differences","changed_flag_mask")
LABELS=("first_reread","first_last","later_reread","later_last")


def hashes():
    files=[Path(__file__),ASM,CHECK,PLAN,parent.META,Path(parent.__file__),Path(prior.__file__),
           Path(libc.__file__),HERE/"name_parent.cpp"]
    return {f.name:parent.digest(f) for f in files}


def digest(value):
    return sha256(value).hexdigest()


def observe(name,data,original):
    """Pin both short branches. Long comparison is never replaced with a partial one."""
    require(data[:41]==original[:41] and original[41:43]==b"\x85\xc0","operand prefix")
    if name=="O":
        return [51,55,51,55]
    require(data[64:69]==b"\xe9"+pack("<i",PLT-FAST-69),"cold edge")
    if name=="D":
        require(data[:62]==original,"changed direct short body")
        return [51,55,51,55]
    take_=lambda p,*seq:take(libc.length.DIS,data,p,*seq)
    normal=("movzx ecx, byte ptr [rsi + rax]","movzx eax, byte ptr [rdi + rax]","sub eax, ecx","ret")
    if name=="B":
        early=take_(41,"test al, 1","je 0x45","bsf eax, eax")
        take_(early,"movzx ecx, byte ptr [rsi]","movzx eax, byte ptr [rdi]","sub eax, ecx","ret")
        late=take_(69,"test eax, eax","je 0x56","bsf eax, eax")
        require(take_(late,*normal)==len(data)==87,"secondary arm")
        return [early,early+3,late,late+4]
    if name=="T":
        at=take_(41,"tzcnt eax, eax","jb 0x3a")
        require(take_(at,*normal)==58 and take_(58,"xor eax, eax","ret")==61,"zero mask")
    else:
        require(name=="F","version")
        at=take_(41,"test eax, eax","je 0x3b","bsf eax, eax")
        require(take_(at,*normal)==59,"fallthrough")
    return [at,at+4,at,at+4]


def check_changes(code,positions):
    """An omitted reload must fail even when the first pair of byte reads agrees."""
    result={}
    for name,data in code.items():
        if name=="O":
            continue
        changes={}
        for pc in sorted({24,30,64,*positions[name]}):
            bad=data[:pc]+b"\x90"+data[pc+1:]
            try:
                observe(name,bad,code["O"])
            except ValueError as error:
                changes[str(pc)]=error.args[0]
            else:
                raise ValueError("unobserved mutation",name,pc)
        result[name]=changes
    return result


def assemble(folder):
    original=prior.body()[:62]
    libc.decode(original,0,True)
    (folder/"original.bin").write_bytes(original)
    (folder/"prefix.bin").write_bytes(original[:41])
    code={"O":original}
    for k,flag in OPTIONS.items():
        subprocess.run(["gcc","-D"+flag,"-c",ASM,"-o","variant.o"],cwd=folder,check=True)
        obj=ELFFile(BytesIO((folder/"variant.o").read_bytes()))
        require(not obj.get_section_by_name(".rela.text"),"unresolved local target")
        code[k]=obj.get_section_by_name(".text").data()
    reads={k:observe(k,v,original) for k,v in code.items()}
    return code,reads


def signals(folder,code,pointers):
    header="".join("constexpr unsigned "+label+"[]={"+",".join(str(pointers[k][i]) for k in ORDER)+"};\n"
                   for i,label in enumerate(LABELS))
    (folder/"locations.h").write_text("#ifdef __cplusplus\n"+header+"#endif\n")
    stubs=[".text"]
    for k,text in code.items():
        output=k+".bin"
        (folder/output).write_bytes(text)
        name="func_"+k.lower()
        stubs.extend([".balign 128",".global "+name,name+":",f'.incbin "{output}"'])
    stubs.append('.section .note.GNU-stack,"",@progbits')
    (folder/"comparison.S").write_text("\n".join(stubs)+"\n")
    subprocess.run(["g++","-std=c++20","-O2","-fno-pie","-no-pie","-Wl,--build-id=none","-Wall","-Wextra",
                    "-Werror","-include","locations.h",CHECK,"comparison.S","-o","observe"],cwd=folder,check=True)
    raw=(folder/"observe").read_bytes()
    elf=ELFFile(BytesIO(raw))
    for k,body in code.items():
        symbol,=elf.get_section_by_name(".symtab").get_symbol_by_name("func_"+k.lower())
        pos,=elf.address_offsets(symbol["st_value"],len(body))
        require(raw[pos:pos+len(body)]==body,"wrong signal target")
    output=subprocess.run([folder/"observe"],check=True,capture_output=True,text=True)
    stats={}
    for k,line in zip(ORDER,output.stdout.splitlines(),strict=True):
        counts=dict(zip(FIELDS,map(int,line.split()),strict=True))
        require(list(counts.values())[:3]==[8976,1056,528],"unexpected native samples")
        stats[k]=counts
    return dict(binary=digest(raw),counts=stats)


def redirect(raw):
    take(libc.length.DIS,raw,CALL,"call 0x8023e0")
    return raw[:CALL+1]+pack("<i",FAST-CALL-5)+raw[CALL+5:]


def files(folder):
    return {k:parent.digest(folder/k) for k in (*ORDER,"observe","shapes.inc")}


def prepare(folder,stock,trial):
    require(__debug__ and not folder.exists(),"need fresh directory")
    raw,product=stock.read_bytes(),trial.read_bytes()
    a,b=parent.NATIVE["lookup"]
    from patcher.angle_product import PRODUCT
    require(digest(raw)==parent.ORIGINAL and digest(product)==PRODUCT and raw[a:b]==product[a:b],"wrong parent")
    binding=libc.binding(raw)
    require(int(binding["plt"],16)==PLT,"wrong stub")
    origin=libc.implementations()["system_copy"]
    folder.mkdir(mode=0o700,parents=True)
    parent.inputs(folder)
    data,indices=assemble(folder)
    alterations=check_changes(data,indices)
    stats=signals(folder,data,indices)
    print(stats["counts"],flush=True)
    changed=redirect(raw)
    fingerprint=None
    base=None
    for name in ORDER:
        block=data["O"].ljust(128,b"\xcc")+data["D" if name=="O" else name]
        source=raw if name=="O" else changed
        side=parent.native(source,folder,name,stable_object=True,comparison=(HOST,block))
        require(side.pop(".fixture_host_comparison")==digest(block),"local comparison section")
        fingerprint=fingerprint or side
        require(side==fingerprint,"unrelated fixture change")
        prior.checked(folder,name)
        obj=(folder/name).read_bytes()
        elf=ELFFile(BytesIO(obj))
        position,=elf.address_offsets(CALL,5)
        body,=elf.address_offsets(FAST,len(block)-128)
        require(obj[body:body+len(block)-128]==block[128:] and
                obj[position:position+5]==source[CALL:CALL+5],"link layout")
        if name=="O":
            base=obj
        if name=="D":
            require(obj==base[:position]+source[CALL:CALL+5]+base[position+5:],"direct call changed other bytes")
    info=dict(cpu=prior.CPU,images=dict(stock=digest(raw),M=digest(product)),binding=binding,origin=origin,
              identity=digest(raw[a:b]),bodies={k:digest(v) for k,v in data.items()},positions=indices,
              signals=stats,negative=alterations,files=files(folder),sources=hashes(),common=fingerprint)
    (folder/"inputs.json").write_bytes(parent.blob(info))
    print("ready",digest(parent.blob(info)))


def compare(left,right):
    changes=[100*(y/x-1) for x,y in zip(left,right,strict=True)]
    spreads=[100*(max(x)-min(x))/median(x) for x in (left,right)]
    slow=sum(x>0 for x in changes)
    typical=median(changes)
    direction="mixed"
    if max(spreads)<abs(typical):
        if min(changes)>0:
            direction="slower"
        if max(changes)<0:
            direction="faster"
    return dict(changes=changes,median=typical,slower=slow,direction=direction,warning=slow>=9)


def review(data):
    info=data["inputs"]
    require(info["sources"]==hashes() and info["cpu"]==31 and info["images"]["stock"]==parent.ORIGINAL,
            "changed source identities")
    require(data["order"]==RUNS and len(data["runs"])==len(ORDER)*len(RUNS),"incomplete trial")
    values={k:{j:[] for j in ORDER} for k in parent.TASKS}
    for n,run in enumerate(data["runs"]):
        i,j=divmod(n,len(ORDER))
        key=RUNS[i][j]
        require((run["round"],run["key"])==(i,key),"changed order")
        for task,line in zip(prior.tasks(i),run["tasks"],strict=True):
            k,reps,actual,visited,ns=line
            require(k==task and (actual,visited)==parent.EXPECTED[k] and
                    reps==(8192 if 5<=k<=10 and k!=7 else 512) and type(ns) is int and ns>0,
                    "unmatched workload",n,key,task)
            values[parent.TASKS[k]][key].append(ns/reps)
    result={}
    for name,times in values.items():
        rows=result[name]={}
        for k,v in times.items():
            require(len(v)==len(RUNS),"omitted sample")
            rows[k]=dict(median=median(v),worst=max(v),spread=100*(max(v)-min(v))/median(v))
        for b in "OD":
            for k in ORDER[1:]:
                if k!=b:
                    rows[b+k]=compare(times[b],times[k])
    eligible={k:all(result[name]["O"+k]["direction"]=="faster" for name in ("none","scattered")) and
                  not any(row["O"+k]["warning"] for row in result.values()) and
                  info["signals"]["counts"][k]["flag_differences"]==0 for k in ORDER[1:]}
    return dict(tasks=result,eligible=eligible)


def display(data):
    stats=review(data)
    for k,v in stats["tasks"].items():
        print(k,*(round(v[t]["median"],1) for t in ORDER),*(f"{t} {v[t]['median']:+.1f}% "
              f"{v[t]['slower']} {v[t]['direction']}" for t in ("OD","OF","OB","OT","DF","DB","DT")))
    print("eligible",stats["eligible"])


def time(folder,independent):
    require(__debug__ and folder!=independent,"independent builds")
    receipt=folder/"inputs.json"
    require(receipt.read_bytes()==(independent/"inputs.json").read_bytes(),"inconsistent receipts")
    info=json.loads(receipt.read_bytes())
    require(info["files"]==files(folder)==files(independent) and info["sources"]==hashes(),"changed inputs")
    os.sched_setaffinity(0,{prior.CPU})
    require(os.sched_getaffinity(0)=={31},"affinity")
    data=dict(order=RUNS,inputs=info,runs=[])
    with (folder/"runs.jsonl").open("x") as log:
        for i,order in enumerate(RUNS):
            for k in order:
                raw=subprocess.check_output([folder/k,str(i)],text=True)
                record=dict(round=i,key=k,tasks=[list(map(int,line.split())) for line in raw.splitlines()])
                data["runs"].append(record)
                print(json.dumps(record,separators=(",",":")),file=log,flush=True)
            print(i+1,order,flush=True)
    require(info["files"]==files(folder)==files(independent),"changed measurements")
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
