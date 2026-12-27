"""Two adjacent insertion calls. Bound repeated saves and retain actual stack-write counterexamples."""
from argparse import ArgumentParser
from bisect import bisect_right
from collections import Counter,defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from struct import iter_unpack,pack,unpack_from

from capstone import CS_GRP_JUMP,CS_GRP_RET,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
from elftools.elf.elffile import ELFFile

from benchmarks import copy_parent as copy
from patcher import ORIGINAL,angle_product,build,unwind
from . import blocks,insert_events as old,inplace_closure
from .register_machine import DIS
from .root_flow import require,take


COPY=0xa2b3b0
KEY=0xa2b210
MERGE=0xa381c0
END=COPY+10
# This is the first free byte following the two callees in the *test* section.
# The original program has other code beyond this section. Never write this
# local fixture at that address in any installable image.
GUARD=copy.END
REGS=("rbp","r15","r14","r13","r12","rbx")
CALLERS={0xa2ae5a:0xa2ae48,0xa2af11:0xa2aeff}
ADDRESSES=tuple(blocks.SP-16-8*j for j in range(6))
STACK=bytes.fromhex("55415741564155415453")
RESERVE=bytes.fromhex("488d6424e8")*2
DIRECT=bytes.fromhex("2e66488da424d0ffffff")
BRANCH=bytes.fromhex("e9")+pack("<i",GUARD-COPY-5)+b"\x90"*5


def guard():
    code=bytearray()
    for j,encoded in enumerate(("48396c24","4c397c24","4c397424","4c396c24","4c396424","48395c24")):
        code.extend(bytes.fromhex(encoded)+pack("<b",-8*(1+j)))
        code.extend(bytes((0x75,52-len(code)-2)))
    for restore in (bytes.fromhex("488d6424d0"),STACK):
        code.extend(restore)
        code.extend(b"\xe9"+pack("<i",END-GUARD-len(code)-5))
    require(len(code)==67,"guard length")
    return bytes(code)


def frame(blob,pc,index,base,parser):
    start,slot=index[bisect_right(index,(pc,1<<64))-1]
    fde=parser._parse_entry_at(slot-base)
    end=start+fde["address_range"]
    body={i.address:i for i in DIS.disasm(blob[start:end],start)}
    require(start<=pc<end and sum(op.size for op in body.values())==end-start,"incomplete frame",hex(pc))
    return start,fde,body


def incoming(blob):
    """Check all apparent calls and inbound jumps rather than assuming two call sites."""
    elf=ELFFile(BytesIO(blob))
    index=unwind.index(elf)
    base,reader=unwind._info(elf)
    receivers={COPY:[],KEY:[],MERGE:[]}
    for seg in elf.iter_segments():
        if seg["p_type"]!="PT_LOAD" or not seg["p_flags"]&1:
            continue
        a=seg["p_vaddr"]
        require(a==seg["p_offset"],"text offset")
        for marker in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]",seg.data()):
            p=a+marker.end()
            target=p+4+unpack_from("<i",blob,p)[0]
            if target in receivers:
                require(blob[a+marker.start()]==0xe8,"non-call to insertion",hex(a+marker.start()))
                receivers[target].append(a+marker.start())
            require(not COPY<target<END,"offset into prologue",hex(target))
    require(set(receivers[COPY])==CALLERS.keys() and len(receivers[KEY])==20 and len(receivers[MERGE])==16,
            "changed insert fan-in",receivers)
    require(not any(COPY<=s["st_value"]<END for s in elf.get_section_by_name(".dynsym").iter_symbols()),
            "exported entry")
    for name in (".rela.dyn",".rela.plt"):
        for address,_,value in iter_unpack("<QQq",elf.get_section_by_name(name).data()):
            require(not COPY<=value<END and not COPY<=address<END,"entry relocation")
    for receiver in (KEY,MERGE,COPY):
        for pc in receivers[receiver]:
            require(take(DIS,blob,pc,f"call {receiver:#x}")==pc+5,"call length")
    require(take(DIS,blob,0xa2b39a,"add rsp, 8",*("pop "+r for r in reversed(REGS)),"ret")==0xa2b3a9,
            "different key return")
    require(take(DIS,blob,0xa2b3a9,"nop dword ptr [rax]")==COPY,"gap")
    before,_,key_body=frame(blob,KEY,index,base,reader)
    require(before==KEY and [op.address for op in key_body.values() if op.group(CS_GRP_RET)]==[0xa2b3a8],
            "another return")
    for op in key_body.values():
        if op.group(CS_GRP_JUMP):
            require(op.operands[0].type==X86_OP_IMM and op.operands[0].imm in key_body and
                    op.operands[0].imm<=0xa2b39a,"unusual key return")
    start,push,body=frame(blob,COPY,index,base,reader)
    require(start==COPY and blob[COPY:END]==STACK and take(DIS,blob,COPY,*("push "+r for r in REGS))==END,
            "push layout")
    for op in body.values():
        if op.group(CS_GRP_JUMP):
            require(op.operands[0].type==X86_OP_IMM and op.operands[0].imm>=END,"unexpected reuse")
    require(all(not COPY<=p<END for p,_ in inplace_closure.landings(blob,push)),"exception into reserve")
    for pc in range(COPY-130,END+128):
        if blob[pc] in (*range(0x70,0x80),*range(0xe0,0xe4),0xeb):
            dest=pc+2+unpack_from("b",blob,pc+1)[0]
            if COPY<=dest<END:
                require(pc not in key_body and pc not in body,"short prologue edge",hex(pc))
                require(any(op.address<pc<op.address+op.size for op in (*key_body.values(),*body.values()))
                        or 0xa2b3a9<pc<COPY,"unidentified source",hex(pc))
    callers={}
    for target in (COPY,MERGE):
        for pc in receivers[target]:
            start,fde,code=frame(blob,pc,index,base,reader)
            require(pc in code,"not at a frame instruction",hex(pc))
            result=between(code,pc)
            if target==COPY:
                first=CALLERS[pc]
                require(start==copy.START and first+5==pc-13 and result["from"]==[hex(first)] and
                        result["saved_changes"]==[] and result["extra_stores"]==[] and
                        not result["unaccounted"] and not result["unknown_jump"],"unpaired copy",result)
                require(take(DIS,blob,first+5,"mov esi, dword ptr [rbp + 0x44]",
                         "mov rdi, qword ptr [rsp + 0x38]","lea rdx, [rsp + 0x10]")==pc,"other intervention")
                require(all(not first<x<=pc for x,_ in inplace_closure.landings(blob,fde)),"other entry")
            callers[hex(pc)]=dict(target=hex(target),parent=hex(start),**result)
    return dict(key_calls=len(receivers[KEY]),copy_calls=2,merge_calls=len(receivers[MERGE]),relations=callers,
                cfa={hex(p):unwind._state(push,p)[0] for p in (COPY,COPY+5,END)})


def between(code,site):
    """Backward reachability until the first call. Conservative for conditional moves."""
    previous=defaultdict(set)
    unknown=[]
    for pc,i in code.items():
        if i.group(CS_GRP_JUMP):
            operand=i.operands[0]
            if operand.type==X86_OP_IMM:
                previous[operand.imm].add(pc)
            else:
                unknown.append(hex(pc))
        if i.mnemonic!="jmp" and not i.group(CS_GRP_RET):
            previous[pc+i.size].add(pc)
    todo=list(previous[site])
    seen=set()
    approved,others,dirty,writes=set(),set(),set(),set()
    while todo:
        pc=todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        op=code[pc]
        if op.group(CS_GRP_CALL):
            if op.operands[0].type==X86_OP_IMM and op.operands[0].imm==KEY:
                approved.add(hex(pc))
            else:
                others.add(hex(pc))
            continue
        _,assigned=op.regs_access()
        for n in (op.reg_name(r) for r in assigned):
            for full in (*REGS,"rsp"):
                suffixes={"rbp":("bpl",),"rbx":("bh","bl"),"rsp":("spl",)}
                names=(full,"e"+full[1:],full[1:],*suffixes[full]) if full in suffixes else (
                    full,full+"d",full+"w",full+"b")
                if n in names:
                    dirty.add(full)
        if any(q.type==X86_OP_MEM and q.access&2 for q in op.operands):
            writes.add(hex(pc))
        if not previous[pc] or pc==min(code):
            others.add(hex(pc))
        todo.extend(previous[pc]-seen)
    return {"from":sorted(approved),"unaccounted":sorted(others),"saved_changes":sorted(dirty),
            "extra_stores":sorted(writes),"unknown_jump":unknown,"visited":len(seen)}


def check_shape():
    for k,v in (("L",RESERVE),("S",DIRECT)):
        spec=["lea rsp, [rsp - 0x18]"]*2 if k=="L" else ["lea rsp, cs:[rsp - 0x30]"]
        require(take(DIS,v,0,*spec)==10,"wrong reserve")
    g=guard()
    for i,k in enumerate(REGS):
        size=8+8*i
        disp=hex(size) if size>=10 else str(size)
        require(take(DIS,g,i*7,f"cmp qword ptr [rsp - {disp}], {k}","jne 0x34")==7*(i+1),"guard")
    # The two branches from the local test-only section return before
    # the original SUB, which overwrites every arithmetic status bit.
    require(take(DIS,g,42,"lea rsp, [rsp - 0x30]")==47 and
            take(DIS,g,52,*("push "+r for r in REGS))==62,"invalid reserve or recover")
    for i in (47,62):
        require(g[i]==0xe9 and GUARD+i+5+unpack_from("<i",g,i+1)[0]==END,"wrong rejoin")
    require(BRANCH[0]==0xe9 and COPY+5+unpack_from("<i",BRANCH,1)[0]==GUARD,"guard branch")
    return {k:build.digest(data) for k,data in (("L",RESERVE),("S",DIRECT),("G",BRANCH+g))}


def local(m,k):
    require(build.digest(m)==angle_product.PRODUCT and k in "LSG","wrong base")
    out=bytearray(m)
    out[COPY:END]={"L":RESERVE,"S":DIRECT,"G":BRANCH}[k]
    if k=="G":
        out[GUARD:GUARD+len(guard())]=guard()
    return bytes(out)


class Insertion(old.Machine):
    """Exercise six independent interventions after the first POPs."""
    def step(self,vm,addr,size,data):
        if addr-blocks.B==END+4:
            self.rejoin.append((self.snapshot(),bytes(vm.mem_read(blocks.SP-160,256))))
        if addr-blocks.B==old.START_END[self.mode][1]-5 and self.change is not None:
            pos=ADDRESSES[self.change]
            old_value=int.from_bytes(vm.mem_read(pos,8),"little")
            vm.mem_write(pos,point(old_value^1))
            self.injected=True
        super().step(vm,addr,size,data)

    def run(self,mode,case,n,index=None):
        self.change=index
        self.rejoin=[]
        result=super().run(mode,case,n)
        if index is not None:
            require(self.injected,"no intervention")
        return result|dict(rejoin=self.rejoin)


def point(v):
    return pack("<Q",v)


def public(events):
    return [e for e in events if not COPY<=e[0]<END and not GUARD<=e[0]<GUARD+len(guard())]


def compare(a,b):
    diff=[]
    for key,row in a.items():
        if key in ("pushes","frames"):
            continue
        if key=="events":
            if public(row)!=public(b[key]):diff.append(key)
        elif row!=b[key]:
            diff.append(key)
    require(a["rejoin"]==b["rejoin"],"state after common SUB")
    return diff


def test_one(stock,m,key):
    trial=local(m,key)
    counts=Counter()
    issues={}
    trace=sha256()
    for allocate in (False,True):
        ref=Insertion(stock,allocate=allocate)
        new=Insertion(trial,allocate=allocate)
        for mode in ("copy","scaled"):
            cases=["full","full_key","full_both"] if allocate else [k for k in old.cases(mode) if k!="red_zone"]
            for case in cases:
                for n in (*range(16),24,31,63):
                    original=ref.run(mode,case,n)
                    revised=new.run(mode,case,n)
                    require(not compare(original,revised),"state, callback or access",mode,key,case,n)
                    counts[case]+=1
                    counts["faults"]+=len(revised["faults"])
                    counts["callbacks"]+=len(revised["callbacks"])
                    counts["events"]+=len(public(revised["events"]))
                    counts["restored"]+=len(original["pushes"])
                    require(all(original["pushes"]),"unexpected stale slot",mode,key,case,n)
                    trace.update(repr((mode,case,n,revised["state"],public(revised["events"]))).encode())
    return dict(counts=counts,signature=trace.hexdigest(),overwrites=interventions(stock,trial,key))


def interventions(stock,trial,key):
    a,b=Insertion(stock),Insertion(trial)
    examples={}
    for mode in ("copy","scaled"):
        for i,name in enumerate(REGS):
            old_state=a.run(mode,"tail",7,i)
            new_state=b.run(mode,"tail",7,i)
            changes=[k for k in old_state["state"] if old_state["state"][k]!=new_state["state"][k]]
            require(changes==([name] if key!="G" else []) and old_state["pushes"][i] is False and
                    public(old_state["events"])==public(new_state["events"]),
                    "wrong intervention",mode,key,name,changes)
            require((old_state["stack"]==new_state["stack"])==(key=="G"),"unexpected residue")
            if key=="G":
                require(len([p for p in b.pcs if GUARD+52<=p<GUARD+62])==6,
                        "missing correction")
            examples[mode+"/"+name]=dict(slot=16+8*i,changed=changes)
    return examples


def measure(stock,m):
    require(__debug__ and build.digest(stock)==ORIGINAL and build.digest(m)==angle_product.PRODUCT,"images")
    refs=incoming(stock)
    require(refs==incoming(m),"different callers")
    pieces=check_shape()
    variants={k:test_one(stock,m,k) for k in "LSG"}
    require(len({r["signature"] for r in variants.values()})==1,"inconsistent public responses")
    return dict(original=ORIGINAL,motion=angle_product.PRODUCT,inputs=refs,proof=pieces,variants=variants)


if __name__=="__main__":
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("stock",type=Path)
    parser.add_argument("m",type=Path)
    a=parser.parse_args()
    print(json.dumps(measure(a.stock.read_bytes(),a.m.read_bytes()),sort_keys=True,indent=1))
