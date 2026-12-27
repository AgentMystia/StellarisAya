"""Count adjacent register comparisons and tied alternatives, without changing code."""
from bisect import bisect_right
from collections import Counter,defaultdict
from io import BytesIO
import json
from pathlib import Path
import re

from capstone.x86_const import X86_OP_REG
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL,build,unwind
from .name_minimum import SLOT
from .register_machine import DIS
from .root_flow import require


ROOT=Path(__file__).resolve().parents[1]
CONDITIONS={"cmova","cmovbe","cmovg","cmovle"}


def match(sequence):
    """True and false results can differ only at a tie for these changes.

    Distinct source/destination and equal widths only. A clobbered source
    disqualifies the copied SUB pattern. Ignore all intervening operations.
    """
    if len(sequence)<2 or sequence[-1].mnemonic not in CONDITIONS:
        return
    last=sequence[-1]
    if last.operands[0].size not in (4,8):
        return
    width=last.operands[0].size
    def regs(ins):
        if not any(ins.prefix) and len(ins.operands)==2 and all(
                    r.type==X86_OP_REG and r.size==width for r in ins.operands):
            return tuple(o.reg for o in ins.operands)
    target=regs(last)
    if not target or target[0]==target[1]:
        return
    compare=sequence[-2]
    inputs=regs(compare)
    if inputs and compare.mnemonic=="cmp" and set(inputs)==set(target):
        return "cmp",width*8,compare.address
    if inputs and compare.mnemonic=="sub" and len(sequence)>=3:
        copy=sequence[-3]
        pair=regs(copy)
        if copy.mnemonic=="mov" and pair and pair[0]==inputs[0] and pair[0] not in target and (
                {pair[1],inputs[1]}==set(target)):
            return "copy_sub",width*8,copy.address


def activity(indices):
    row=json.loads((ROOT/"evidence/ui-leaves.json").read_bytes())["runs"][0]
    file=ROOT.parent/"build/static-recompile/live"/row["tag"]/"full.tsv"
    require(row["product"]==ORIGINAL and build.digest(file.read_bytes())==row["observations"]["trace"],
            "unexpected selection process")
    pcs=Counter()
    with file.open() as f:
        pid=next(f).split()[2]
        for line in f:
            if line.startswith("#"):
                continue
            _,tid,module,pc=line.split()
            if tid==pid and module=="main":
                pcs[int(pc,16)]+=1
    require(sum(pcs.values())==row["observations"]["main_thread_image"],"selection accounting")
    active=Counter()
    touched=0
    for _,start,at,end,*_ in indices:
        n=sum(pcs[x] for x in range(start,end))
        active["sequences"]+=bool(n)
        active["instructions"]+=pcs[at]
        active["inside"]+=n
        if at==SLOT:
            touched=n
    return dict(trace=row["observations"]["trace"],main=sum(pcs.values()),active=dict(active),
                name_selection=touched)


def count(raw):
    require(__debug__ and build.digest(raw)==ORIGINAL,"unverified image")
    elf=ELFFile(BytesIO(raw))
    sec=elf.get_section_by_name(".text")
    first=sec["sh_addr"]
    require(first==sec["sh_offset"],"text is not identity mapped")
    index=unwind.index(elf)
    base,frames=unwind._info(elf)
    group=defaultdict(set)
    for hit in re.finditer(rb"\x0f[\x46\x47\x4e\x4f][\xc0-\xff]",sec.data()):
        pc=first+hit.start()
        n=bisect_right(index,(pc,1<<62))-1
        if n>=0:
            group[n].add(pc)
    selected=[]
    candidates=partial=0
    for n,positions in sorted(group.items()):
        lo,slot=index[n]
        frame=frames._parse_entry_at(slot-base)
        hi=lo+frame["address_range"]
        require(lo==frame["initial_location"],"frame start")
        if lo<first or hi>first+sec.data_size or not any(lo<=pos<hi for pos in positions):
            continue
        body=list(DIS.disasm_lite(raw[lo:hi],lo))
        if not body or body[-1][0]+body[-1][1]!=hi:
            partial+=1
            continue
        for j,(pc,size,mn,_) in enumerate(body):
            if mn not in CONDITIONS or pc+size-3 not in positions:
                continue
            candidates+=1
            start=body[max(0,j-2)][0]
            sequence=list(DIS.disasm(raw[start:pc+size],start))
            info=match(sequence)
            if info:
                form,width,a=info
                selected.append((lo,a,pc,pc+size,mn,form,width))
    selected.sort()
    require(len({r[2] for r in selected})==len(selected) and
            [k[4:] for k in selected if k[2]==SLOT]==[("cmova","copy_sub",64)],"name example")
    return dict(source=ORIGINAL,frames_with_encoding=len(group),partial=partial,decoded=candidates,
                matches=len(selected),parents=len({row[0] for row in selected}),
                form=dict(Counter(f"{k}/{m}/{n}" for *_,k,m,n in selected)),
                sites=build.digest(json.dumps(selected,separators=(",",":")).encode()),
                ui=activity(selected))


if __name__=="__main__":
    print(json.dumps(count(Path("../../bootstrap/stellaris").read_bytes()),sort_keys=True,indent=1))
