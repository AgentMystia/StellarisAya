"""Recover the meaning of two older length samples using only local archives."""
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
from statistics import median

from elftools.elf.elffile import ELFFile
from patcher import V13,V21B,build
from .register_machine import DIS
from .root_flow import require,take


HERE = Path(__file__).resolve().parents[1]
LAB = HERE.parent/"build/static-recompile"
HEAD,TAIL = "5910880","59108cc"
HASH = "cb66676cc38b84d7988cd1ae05f616b11bd2671add90a9b5495e395c749fecf9"
UI = "81aaa47e77ddc7c0b2dad8aa17536de84fd5f57fdb3dbed7afba4769823e36c5"


def lengths(pc,length,offset):
    """All positive-size normal caller solutions of the truncated observations."""
    require(pc in (HEAD,TAIL) and 0<=length<1<<30 and 0<=offset<1<<30,"bad input row")
    answers = []
    for upper in (0,1<<30):
        n = length+upper+(8 if pc==HEAD else 0)
        for high in (0,1<<30):
            q = offset+high
            if 0<n<1<<31 and ((pc==HEAD and q%8==0 and q+8<=n) or
                              (pc==TAIL and n-n%8<=q<n)):
                answers.append([n,q])
    require(answers,"invalid scalar observation",pc,length,offset)
    return answers


def summary(samples):
    result = {}
    for pc in (HEAD,TAIL):
        observed = [r for r in samples if r[0]==pc]
        minima = [lengths(pc,n,q)[0][0] for _,n,q,_ in observed]
        ordered = sorted(minima)
        result[pc] = dict(count=len(ordered),median=median(ordered),upper=ordered[len(ordered)//2],
                          p90=ordered[len(ordered)*9//10],maximum=ordered[-1],
                          main=[v for v,t in zip(minima,observed,strict=True) if t[3]],
                          selected={str(i):minima.count(i) for i in (47,118,206)})
    return result


def shape(raw):
    require(build.digest(raw)==V13,"v13 identity")
    elf = ELFFile(BytesIO(raw))
    a, = elf.address_offsets(0x5910873,0x68)
    require(a==0x5910873,"wrong code mapping")
    take(DIS,raw,0xa37dac,"mov esi, dword ptr [r12 + 0x1c]","test esi, esi","jle 0xa37d20",
         "mov rdi, qword ptr [r12 + 0x10]","lea rbx, [rsi*4]","xor edx, edx")
    take(DIS,raw,0xa37dd0,"jmp 0x5910873")
    take(DIS,raw,0x5910873,"cmp rbx, 0x20","jb 0x59108c9","sub rbx, 0x20")
    group = list(DIS.disasm(raw[0x5910880:0x59108b3],0x5910880))
    require([op.mnemonic for op in group]==["cmp","je"]*8 and
            [op.operands[0].mem.disp for op in group[::2]]==list(range(0,32,4)),"group width")
    take(DIS,raw,0x59108b3,"add rdx, 0x20","cmp rdx, rbx","jbe 0x5910880",
         "lea rbx, [rbx + 0x20]","cmp rbx, rdx","je 0xa37d20",
         "cmp dword ptr [rdi + rdx], ecx","je 0xa37de3","add rdx, 4","cmp rbx, rdx",
         "jne 0x59108c9")


def report():
    shape((LAB/"candidates/v13/stellaris").read_bytes())
    old,ui = LAB/"live/st13merge2",LAB/"live/eq02pUI"
    require(json.loads((old/"identity.json").read_bytes())["image"]==V13 and
            json.loads((ui/"identity.json").read_bytes())["image"]==V21B and
            json.loads((old/"complete.json").read_bytes())["mode"]=="profileinputs" and
            all(json.loads((old/f"options{i:02d}.json").read_bytes())=={"ai":1,"workers":1}
                for i in (0,1)),"wrong sample sources")
    lines = (old/"sim.tsv").read_bytes()
    metadata,*events = lines.decode().splitlines()
    meta = dict(zip(metadata.split()[1::2],metadata.split()[2::2],strict=True))
    require(meta["lost"]=="0" and meta["period_ns"]=="503000","bad profile")
    matching = []
    all_rows = 0
    for row in events:
        if row.startswith("#"):
            continue
        all_rows += 1
        _,tid,module,pc = row.split("\t")
        if module=="main" and pc in (HEAD,TAIL):
            matching.append((pc,tid==meta["pid"]))
    require(all_rows==int(meta["samples"]),"incomplete sample file")
    aux = (old/"sim.tsv.inputs").read_bytes()
    require(build.digest(aux)==HASH,"wrong merge archive")
    fields = [r.split() for r in aux.decode().splitlines() if r.startswith("merge_loop ")]
    samples = []
    for (pc,main),(_,source,size,cursor,_) in zip(matching,fields,strict=True):
        require(pc==source,"site stream out of order")
        samples.append([pc,int(size),int(cursor),main])
    inputs = (ui/"full.tsv.inputs").read_bytes()
    require(build.digest(inputs)==UI,"wrong selection archive")
    rows = [t.split() for t in inputs.decode().splitlines() if t.startswith(("ship_a ","ship_b "))]
    ship = {k:{s:dict(sorted(Counter(x[3] for x in rows if x[0]==k and (s=="all" or x[1]==s)).items()))
                for s in ("all","group")} for k in ("ship_a","ship_b")}
    return dict(year=dict(tag=old.name,version=V13,ai=1,workers=1,profile=build.digest(lines),
                          source=HASH,samples=all_rows,rows=samples,summary=summary(samples)),
                selection=dict(tag=ui.name,version=V21B,source=UI,ship=ship))


if __name__=="__main__":
    print(json.dumps(report(),sort_keys=True,indent=1))
