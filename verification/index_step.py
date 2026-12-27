"""Prove and replay the complete state at every instruction of the four getters."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from struct import pack

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
import unicorn as uc

from patcher import build
from patcher.index_step import GETTERS,LENGTH,FORM,IDENTITY,assemble
from . import blocks,inplace_closure,serial_vectors
from .blocks import B,REG,SP,HEAP
from .register_machine import Arena,DIS,State,code_at,conjunction,mismatches,walk,word
from .root_flow import require,take


OPERATIONS={"O":"mov edx, edx","N":"nop","E":"lea edx, [rdx]"}
MASK=(1<<64)-1
KEY=0x1800001
TOP=0xffffff
ID=(1<<32)-1
STOP=B+0x5000000
DATABASE=HEAP+0x20000
ITEM=HEAP+0x40000
OTHER=HEAP+0x60000
ROWS=HEAP+0x80000
ADDRESS=HEAP+512
SITES={str(t):("get",pc-17,pc+2,0,0) for t,_,pc,_ in GETTERS}


def proof(data,key,pc,*,mutant=False):
    program=code_at(data,(pc,pc+2))
    require(list(program)==[pc],"instruction extent")
    with Arena() as arena:
        steps=walk(arena,program,pc,{pc+2},State.entry())
        original=State.entry()
        original.gpr["rdx"]="((_ zero_extend 32) ((_ extract 31 0) rdx))"
        wrong=mismatches(steps,{pc+2:("true",original)})
        masked=f"(bvule rdx {word(TOP)})"
        arena.check("after_mask",conjunction(masked,wrong),"sat" if mutant else "unsat")
        if not mutant:
            arena.check("direct",wrong,"sat" if key=="N" else "unsat")
            if key=="N":
                arena.check("direct_set",f"(xor {wrong} (bvugt rdx {word(ID)}))")
        return arena.answers


def slots(raw,pc):
    result=[]
    for at in (pc-29,pc+21):
        ins=next(DIS.disasm(raw[at:at+7],at))
        require(ins.mnemonic=="mov" and ins.op_str.startswith("rax, qword ptr [rip +") and
                ins.operands[1].type==X86_OP_MEM and ins.operands[1].mem.base==X86_REG_RIP and
                ins.operands[1].mem.index==0 and ins.size==7,"unexpected direct load")
        result.append(at+7+ins.operands[1].mem.disp)
    return result


def check_function(raw,image,key,row):
    kind,start,pc,offset=row
    original=list(DIS.disasm(raw[start:start+LENGTH],start))
    final=list(DIS.disasm(image[start:start+LENGTH],start))
    require([(i.address,i.size) for i in original]==[(i.address,i.size) for i in final] and
            sum(i.size for i in final)==LENGTH,"changed instruction locations")
    require(take(DIS,image,pc-17,"mov edx, ecx","and edx, 0xffffff","cmp edx, dword ptr [rax + 0x20]",
                 f"jae {pc+21:#x}","mov rax, qword ptr [rax + 0x18]",OPERATIONS[key],
                 "shl rdx, 4","mov rax, qword ptr [rax + rdx + 8]","test rax, rax",
                 f"je {pc+21:#x}",f"cmp dword ptr [rax + {offset:#x}], ecx")==pc+19,"lookup")
    require(take(DIS,image,pc-22,"test rax, rax",f"je {pc+21:#x}")==pc-17,"table guard")
    require(original[0].op_str=="rax, qword ptr [rdi + 0x1c]","cached object")
    for op in final:
        if op.group(CS_GRP_JUMP):
            require(op.operands[0].type==X86_OP_IMM and not (pc-17<op.operands[0].imm<pc+2),
                    "unexpected alternate entry")
    with Arena() as arena:
        state=State.entry()
        code=code_at(image,(pc-17,pc-9))
        ready=walk(arena,code,pc-17,{pc-9},state)
        actual=ready[0].state
        formula=f"(bvand rcx {word(TOP)})"
        arena.check("actual_mask",f"(distinct {actual.gpr['rdx']} {formula})")
        arena.check("no_upper",f"(bvugt {actual.gpr['rdx']} {word(TOP)})")
        return dict(kind=kind,entry=hex(start),at=hex(pc),count=len(final),slots=list(map(hex,slots(raw,pc))),
                    incoming=arena.answers,instruction=proof(image,key,pc))


def structure(raw,image,key):
    require(__debug__ and build.digest(raw)==IDENTITY["O"] and build.digest(image)==IDENTITY[key],
            "different lookup identity")
    cursor=0
    details={}
    for row in GETTERS:
        kind,start,pc,offset=row
        require(raw[cursor:pc]==image[cursor:pc] and image[pc:pc+2]==FORM[key],"unexpected code")
        cursor=pc+2
        details[str(kind)]=check_function(raw,image,key,row)
    require(image[cursor:]==raw[cursor:],"changed trailing bytes")
    return dict(identity=build.digest(image),checks=details,frames=inplace_closure.frames(image,SITES),
                incoming=serial_vectors.incoming(image,{},other=SITES))


def page(a):
    return a&-4096


class Getter:
    """Capture the entire integer state on entry to every instruction."""
    def __init__(self,image,row):
        self.kind,self.start,self.pc,self.offset=row
        self.table,self.fallback=[B+x for x in slots(image,self.pc)]
        u=self.vm=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        region=page(B+self.start)
        u.mem_map(region,8192,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        u.mem_write(B+self.start,bytes(image[self.start:self.start+LENGTH]))
        for a in set(map(page,(HEAP,SP,DATABASE,ITEM,ROWS,self.table,self.fallback,STOP,
                              ROWS+16*TOP,ROWS+16*(KEY&TOP),ROWS+16*0xffff,ROWS+16*0x10000))):
            u.mem_map(a,4096)
        u.mem_write(SP,pack("<Q",STOP))
        u.ctl_exits_enabled(True)
        self.initial=u.context_save()
        u.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.read)
        u.hook_add(uc.UC_HOOK_MEM_INVALID,self.read)
        u.hook_add(uc.UC_HOOK_CODE,self.observe)

    def state(self):
        return tuple(self.vm.reg_read(r) for r in REG.values())

    def read(self,vm,k,a,n,value,_):
        self.events.append(("memory",vm.reg_read(REG["rip"])-B,k,a,n))
        return False

    def observe(self,u,pc,size,_):
        site=pc-B
        self.events.append(("step",site,size,self.state()))
        if self.publish:
            if site in self.changes:
                for addr,data in self.changes[site]:
                    u.mem_write(addr,data)

    def run(self,registers,*,number=KEY,cached=0,other=False,limit=TOP+1,
            absent=False,empty=False,wrong=False,publish=False,fault=None,direct=False,remaining=None):
        u=self.vm
        u.context_restore(self.initial)
        self.events=[]
        self.publish=publish
        self.changes={}
        pc=self.pc
        cast=number if not other else ID
        index=cast&TOP
        row=ROWS+index*16+8
        block=0 if empty else DATABASE
        item=0 if absent else ITEM
        address=ADDRESS
        pointer=ROWS
        inaccessible=HEAP+0x5000
        if fault=="object":address=inaccessible
        if fault=="limit":block=inaccessible
        if fault=="row":pointer=inaccessible-index*16-8
        if remaining is not None:
            require(1<=remaining<=8 and not publish,"invalid page test")
            pointer=ROWS+4096-remaining-index*16-8
        if fault=="generation":item=inaccessible
        def cell(addr,value,width=8,at=None):
            raw=pack("<Q" if width==8 else "<I",value)
            if at is not None and publish:
                self.changes.setdefault(at,[]).append((addr,raw))
                raw=bytes(i^255 for i in raw)
            u.mem_write(addr,raw)
        cell(ADDRESS+28,cached)
        cell(ADDRESS+8,self.kind+int(other),at=self.start+(9 if cached else 17 if self.kind<128 else 20))
        cell(ADDRESS+16,number,4,pc-32)
        cell(self.table,block,at=pc-29)
        cell(DATABASE+32,limit,4,pc-9)
        cell(DATABASE+24,pointer,at=pc-4)
        if remaining is None:
            cell(row,item,at=pc+6)
        else:
            u.mem_write(ROWS+4096-remaining,pack("<Q",item)[:remaining])
        cell(ITEM+self.offset,cast^int(wrong),4,pc+16)
        cell(self.fallback,OTHER,at=pc+21)
        if publish:
            self.changes.setdefault(pc-9,[]).append((self.table,pack("<Q",0)))
            self.changes.setdefault(pc+6,[]).append((DATABASE+24,pack("<Q",inaccessible)))
            self.changes.setdefault(pc+16,[]).append((row,pack("<Q",0)))
        protection=dict(source=HEAP,table=self.table,fallback=self.fallback,stack=SP).get(fault)
        if protection is not None:
            u.mem_protect(page(protection),4096,uc.UC_PROT_NONE)
        state=registers|dict(rdi=address)
        for name,value in state.items():
            u.reg_write(REG[name],value)
        u.ctl_set_exits([B+pc+2] if direct else [STOP])
        reason=0
        try:
            u.emu_start(B+(pc if direct else self.start),0,count=48)
        except uc.UcError as exc:
            reason=exc.errno
        finally:
            if protection is not None:
                u.mem_protect(page(protection),4096,uc.UC_PROT_ALL)
        after=dict(zip(REG,self.state(),strict=True))
        require(reason or after["rip"]==(B+pc+2 if direct else STOP),"unterminated lookup")
        return reason,after,self.events


def fixtures():
    numbers=(0,1,KEY,0x80000001,0xff000001,0xffff,0x10000,TOP-1,TOP,ID)
    for number in numbers:
        for update in (False,True):
            for opt in ({},{"absent":True},{"empty":True},{"wrong":True},
                        {"limit":number&TOP},{"limit":(number&TOP)+1},{"other":True},
                        {"cached":ITEM},{"cached":ITEM,"other":True}):
                yield dict(number=number,publish=update,**opt)
    for fault in ("object","source","table","limit","row","generation","fallback","stack"):
        yield dict(fault=fault,wrong=fault=="fallback")
    for remaining in range(1,9):
        yield dict(number=1,remaining=remaining,fault="split" if remaining<8 else None,publish=False)


def oracle(test):
    if test.get("cached"):
        return OTHER if test.get("other") else ITEM
    effective=ID if test.get("other") else test["number"]
    if test.get("absent") or test.get("empty") or test.get("wrong"):
        return OTHER
    if effective&TOP>=test.get("limit",TOP+1):
        return OTHER
    return ITEM


def replay(images,row):
    rng=Random(27144646)
    machines={k:Getter(data,row) for k,data in images.items()}
    hits=Counter()
    faults=Counter()
    passes=Counter()
    trace=sha256()
    for test in fixtures():
        state=blocks.registers(rng)
        state["eflags"]|=rng.getrandbits(12)&0xcd5
        base=machines["O"].run(state,**test)
        reason,after,events=base
        require(bool(reason)==bool(test.get("fault")),"failure path",test,reason)
        if reason:
            faults[hex(after["rip"]-B)]+=1
        else:
            require(after["rax"]==oracle(test),"wrong handle",row,test,hex(after["rax"]))
            hits["publish" if test["publish"] else "initial"]+=1
        for label in ("step","memory"):
            passes[label]+=sum(e[0]==label for e in events)
        passes["visited"]+=sum(e[:2]==("step",row[2]) for e in events)
        for key in ("N","E"):
            actual=machines[key].run(state,**test)
            require(actual==base,"different boundary",key,row,test)
        trace.update(repr(base).encode())
    controls={}
    for x in (0,TOP,ID,ID+1,1<<63,MASK):
        state=blocks.registers(rng)|dict(rdx=x)
        answer=machines["O"].run(state,direct=True)
        require(answer[1]["rdx"]==x&ID,"low projection")
        changed=[k for k,vm in machines.items() if vm.run(state,direct=True)!=answer]
        require(changed==(["N"] if x>ID else []),"direct witness",x,changed)
        controls[hex(x)]=changed
    return dict(cases=dict(hits),failures=dict(faults),visits=dict(passes),direct=controls,
                trace=trace.hexdigest())


def controls(raw,row):
    pc=row[2]
    state=blocks.registers(Random(27144646))
    reference=Getter(raw,row).run(state)
    require(reference[1]["rax"]==ITEM,"unusable control")
    found={}
    data=bytearray(raw)
    for tag,code in (("generation","89 ca"),("base_as_index","89 c2"),("short_id","89 d1")):
        data[pc:pc+2]=bytes.fromhex(code)
        checks=proof(data,"bad",pc,mutant=True)
        vm=Getter(data,row)
        reason,regs,events=vm.run(state)
        require(reason or regs["rax"]!=ITEM,"ineffective control",tag)
        different=next(j for j,(x,y) in enumerate(zip(reference[2],events)) if x!=y)
        found[tag]=dict(test=checks["after_mask"],first=different,stop=hex(regs["rip"]-B),
                        fault=bool(reason),fallback=not reason and regs["rax"]==OTHER)
    return found


def verify(raw):
    images={k:assemble(raw,k) for k in FORM}
    structure_by_key={k:structure(raw,image,k) for k,image in images.items()}
    for k in ("N","E"):
        for field in ("frames","incoming"):
            require(structure_by_key[k][field]==structure_by_key["O"][field],"different preconditions")
    references=inplace_closure.data_references(raw,{str(t):("get",pc,pc+2,0,0) for t,_,pc,_ in GETTERS})
    return dict(structure=structure_by_key,refs=references,
                replay={str(row[0]):replay(images,row) for row in GETTERS},
                controls={str(row[0]):controls(raw,row) for row in GETTERS})


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("original",type=Path)
    args=cli.parse_args()
    print(json.dumps(verify(args.original.read_bytes()),sort_keys=True,indent=1))
