"""The signed/unsigned 16-byte key search in Linux 27144646.

Bitvector paths from final instructions. Check the real parent and
accessor bodies with two controlled virtual methods.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import pack, pack_into
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, inplace, unwind
from . import blocks, inplace_closure, serial_vectors
from .register_machine import (Arena, DIS, State, code_at, compare, conjunction,
                               disjunction, inv, mismatches, summary, walk, word)
from .root_flow import require,take

BEGIN,END=0x14bcfd0,0x14bd0ca
ID,KIND,LIMIT=0x1a7a150,0x1a7a180,0x1a7a187
CHECK,INIT,HALF,READ,CHOICE,EXIT=(0x14bd020,0x14bd039,0x14bd062,0x14bd06e,0x14bd083,0x14bd090)
SITES=dict(pair_header=("pair_search",INIT,HALF,HALF,EXIT),
           pair_choice=("pair_search",CHOICE,EXIT,HALF,EXIT))
GUARD=dict(pair_search=("pair_search",CHECK,EXIT,HALF,EXIT))
FLAGS={"O":("-DORIGINAL",),"G":(),"C":("-DSELECT",),"M":("-DPRODUCT",)}


def assemble(raw,key):
    with TemporaryDirectory() as tmp:
        chunks=inplace.compile_blocks(Path(tmp),["pair"],flags=FLAGS[key],
                                      definitions={"pair":("pair_search.S",SITES)})
    return inplace.replace(raw,chunks)[0]


def setup(arena,code,*,bad=False):
    # After MOVSXD, TEST and JLE have excluded zero and negative lengths.
    init=State.entry()
    init.gpr["rdx"]="r8"
    init.flags=compare("rbx",word(0))
    del init.flags["af"]
    guard=f"(and (bvugt rbx {word(0)}) (bvule rbx {word(0x7fffffff)}))"
    q=f"(bvlshr rbx {word(1)})"
    end=init.copy()
    end.gpr.update(rdi=q,rcx=word(0),rsi=f"(bvshl {q} {word(4)})")
    end.flags=compare(word(0,32),word(0,32),32)
    del end.flags["af"]
    cases={READ:("true",end)}
    paths=walk(arena,code,INIT,cases,init)
    arena.check("positive entry",conjunction(guard,mismatches(paths,cases)),"sat" if bad else "unsat")
    return summary(paths)


def selection(arena,code,*,bad=False):
    # Demand equality even for arbitrary n and h, including address wrap.
    # The two field reads before this cut established the Boolean in RBP.
    flag=f"(= rbp {word(1)})"
    guard=disjunction(flag,f"(= rbp {word(0)})")
    left=f"(bvule rbx {word(1)})"
    step=f"(ite {flag} (bvsub rbx rdi) {word(0)})"
    shift=arena.bind(f"(bvshl {step} {word(4)})")
    end=State.entry()
    end.gpr.update(rbx="rdi",rsi=shift,rdx=f"(bvadd rdx {shift})")
    end.flags=compare("rbx",word(1))
    cases={HALF:(inv(left),end),EXIT:(left,end)}
    state=State.entry()
    state.flags={}
    paths=walk(arena,code,CHOICE,cases,state)
    arena.check("which half",conjunction(guard,mismatches(paths,cases)),"sat" if bad else "unsat")
    return summary(paths)


def iteration():
    # a and b are responses to the two reads, in temporal order. Do not
    # infer a snapshot, alignment, or sortedness from the lexicographic test.
    with Arena() as a:
        lo="((_ extract 31 0) rax)"
        hi="((_ extract 31 0) r15)"
        x="((_ extract 31 0) rdx)"
        y="((_ extract 31 0) rsi)"
        below=compare(x,lo,32)["cf"]
        flags=compare(y,hi,32)
        less=f"(distinct {flags['sf']} {flags['of']})"
        val=f"(ite {flags['zf']} (ite {below} {word(1)} {word(0)}) (ite {less} {word(1)} {word(0)}))"
        spec=f"(or (bvslt {y} {hi}) (and (= {y} {hi}) (bvult {x} {lo})))"
        a.check("response pair",f"(distinct {val} (ite {spec} {word(1)} {word(0)}))")
        a.check("negative unsigned",f"(and (distinct {y} {hi}) (xor {spec} (bvult {y} {hi})))","sat")
        width=f"(and (bvugt rbx {word(1)}) (bvule rbx {word(0x7fffffff)}))"
        half=f"(bvlshr rbx {word(1)})"
        step=f"(bvsub rbx {half})"
        a.check("remaining rows",conjunction(width,disjunction(f"(bvuge {half} rbx)",
                f"(= {half} {word(0)})",f"(bvugt {step} rbx)",
                f"(bvugt (bvadd {step} {half}) rbx)")))
        a.check("counter limit",conjunction(width,f"(bvuge {half} {word(1<<30)})"))
        signed="((_ sign_extend 32) ((_ extract 31 0) rbx))"
        stride=f"(bvshl {signed} {word(4)})"
        a.check("empty test",f"(xor (= r8 (bvadd r8 {stride})) (= {signed} {word(0)}))")
        a.check("negative is empty",f"(and (bvslt {signed} {word(0)}) (distinct {stride} {word(0)}))","sat")
        return a.answers


def structure(raw,image,version):
    require(__debug__ and sha256(raw).hexdigest()==ORIGINAL,"unrecognized input")
    require(raw[:INIT]==image[:INIT] and raw[HALF:CHOICE]==image[HALF:CHOICE]
            and raw[EXIT:]==image[EXIT:],"unrelated edits")
    require(take(DIS,image,0x14bd019,"mov r8, qword ptr [r14 + 0x1dd8]",
                 "movsxd rbx, dword ptr [r14 + 0x1de4]","mov r9, rbx","shl r9, 4",
                 "add r9, r8","mov rdx, r8","test rbx, rbx",f"jle {EXIT:#x}")==INIT,"count")
    require(take(DIS,image,HALF,"shr rdi, 1","mov rsi, rdi","shl rsi, 4","xor ecx, ecx")==READ,
            "index")
    require(take(DIS,image,READ,"cmp dword ptr [rdx + rsi + 0xc], eax","setb cl","xor ebp, ebp",
                 "cmp dword ptr [rdx + rsi + 8], r15d","setl bpl","cmove ebp, ecx")==CHOICE,"key")
    elf=ELFFile(BytesIO(image))
    base,parser=unwind._info(elf)
    f=parser._parse_entry_at(dict(unwind.index(elf))[BEGIN]-base)
    require(BEGIN+f["address_range"]==END,"function size",f["address_range"])
    require(all(unwind._state(f,pc)==unwind._state(f,CHECK) for pc in range(CHECK,EXIT)),
            "frame transition")
    code=code_at(image,(CHECK,EXIT))
    with Arena() as a:
        results=dict(first=setup(a,code),step=selection(a,code),checks=a.answers)
    if version=="O":
        require(raw==image,"failed to reproduce original")
    return results|dict(incoming=serial_vectors.incoming(image,{},other=GUARD),
                        frames=inplace_closure.frames(image,GUARD),
                        references=inplace_closure.data_references(image,GUARD))


def negative(image,key):
    # The guard must be sensitive to RDI's source, the step direction,
    # row size and final iteration. No switch to a different base image.
    body=bytearray(image[CHECK:EXIT])
    code=code_at(image,(CHECK,EXIT))
    branch={"C":(0x14bd08b,1),"M":(0x14bd08c,2),"G":(0x14bd086,1)}[key]
    require(code[INIT].op_str=="rdi, rbx","source mutation")
    result={}
    for name,(pc,bits) in dict(source=(INIT+2,8),direction=branch,
                               width=(0x14bd055,1),limit=(0x14bd05c,1)).items():
        body[pc-CHECK]^=bits
        changed={i.address:i for i in DIS.disasm(bytes(body),CHECK)}
        require(changed.keys()==code.keys(),"mutation changed boundaries")
        with Arena() as a:
            (setup if name=="source" else selection)(a,changed,bad=True)
            result[name]=dict(pc=hex(pc),delta=bits,checks=a.answers)
        body[pc-CHECK]^=bits
    return result


OWNER,PERSON,VT=blocks.HEAP,blocks.HEAP+0x2100,blocks.HEAP+0x3000
RETURN=blocks.B+BEGIN-1
RSP=blocks.SP-8
METHOD=blocks.B+ID-0x120
LOW=blocks.END-65536
MASK=(1<<64)-1


class Parent:
    def __init__(self,image):
        vm=self.vm=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        vm.ctl_exits_enabled(True)
        vm.ctl_set_exits([RETURN])
        for lo,hi in ((BEGIN,END),(ID,LIMIT)):
            page=lo&-4096
            vm.mem_map(blocks.B+page,((hi+4095)&-4096)-page,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
            vm.mem_write(blocks.B+lo,image[lo:hi])
        # Each controlled getter only reads its own field, then returns.
        vm.mem_write(METHOD,bytes.fromhex("8b4708c3 8b470cc3"))
        vm.mem_map(OWNER,16384)
        vm.mem_map(LOW,65536,uc.UC_PROT_READ)
        vm.mem_map(RSP&-4096,4096)
        vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.access)
        vm.hook_add(uc.UC_HOOK_MEM_INVALID,self.invalid)
        for pc in (READ+4,0x14bd07c):
            vm.hook_add(uc.UC_HOOK_CODE,self.change,begin=blocks.B+pc,end=blocks.B+pc)
        self.clean=vm.context_save()

    def access(self,vm,kind,at,size,value,_):
        if kind==uc.UC_MEM_READ:
            try:
                value=int.from_bytes(vm.mem_read(at,size),"little")
            except uc.UcError:
                value=None
        else:
            value&=(1<<(8*size))-1
        self.events.append((vm.reg_read(blocks.REG["rip"])-blocks.B,kind,at,size,value))

    def invalid(self,vm,kind,at,size,value,_):
        self.fault=(vm.reg_read(blocks.REG["rip"])-blocks.B,kind,at,size)
        return False

    def change(self,vm,pc,size,_):
        if self.publish==pc-blocks.B:
            row=(vm.reg_read(blocks.REG["rdx"])+vm.reg_read(blocks.REG["rsi"]))&MASK
            vm.mem_write(row+8,pack("<iI",-1,0xffffffff))
            # Later iterations must keep their register-resident base and count.
            vm.mem_write(OWNER+0x1dd8,bytes(16))
            self.publish=None

    def run(self,state,data,where,table,publish):
        vm=self.vm
        vm.context_restore(self.clean)
        self.events,self.fault,self.publish=[],None,publish
        vm.mem_write(OWNER,data)
        vm.mem_write(RSP-64,b"\xcc"*64+blocks.q(RETURN))
        if table:
            vm.mem_write(where,table)
        for name,value in state.items():
            vm.reg_write(blocks.REG[name],value)
        try:
            vm.emu_start(blocks.B+BEGIN,0,count=3000)
        except uc.UcError as exc:
            require(self.fault and exc.errno==uc.UC_ERR_READ_UNMAPPED,"unplanned access",exc)
        require(self.publish is None and (self.fault or vm.reg_read(blocks.REG["rip"])==RETURN),
                "incomplete membership parent")
        return dict(regs={k:vm.reg_read(v) for k,v in blocks.REG.items()},trace=self.events,
                    fault=self.fault,stack=bytes(vm.mem_read(RSP-64,72)),
                    table=bytes(vm.mem_read(where,len(table))) if table else b"",
                    header=bytes(vm.mem_read(OWNER+0x1dd8,16)))


def compare_parents(images):
    players={k:Parent(img) for k,img in images.items()}
    rng=Random(27144646)
    totals=Counter()
    faults=Counter()
    visits=Counter()

    def case(rows,kind,number,mode="ordinary",*,early=0,publish=None,
             n=None,start=None,where=None,partial=None,fail=None):
        n=len(rows) if n is None else n
        if kind not in (0,1,2):
            number=0xffffffff
        table=(b"".join(pack("<QiI",j,a,b) for j,(a,b) in enumerate(rows))
               if partial is None else partial)
        where=blocks.END-len(table) if where is None else where
        start=where if start is None else start
        data=bytearray(16384)
        pack_into("<I",data,0x20,0x84)
        pack_into("<QIi",data,0x1dd8,start&MASK,0,n)
        pack_into("<QQ",data,VT-OWNER+0x60,METHOD,METHOD+4)
        p=PERSON-OWNER
        pack_into("<QII",data,p,VT,0x84 if early==1 else 1,0x84 if early==2 else 2)
        pack_into("<i",data,p+0xb4,kind)
        if kind in (0,1,2):
            pack_into("<I",data,p-(8,0x68,0x28)[kind],number)
        state=blocks.registers(rng)|dict(rdx=rng.getrandbits(64),rsi=PERSON,rdi=OWNER,rsp=RSP)
        state["eflags"]|=rng.getrandbits(16)&0x8d5
        result=None
        for key,vm in players.items():
            got=vm.run(state,bytes(data),where,table,publish)
            if key=="O":
                result=got
            require(got==result,"parent comparison",mode,n,key,kind,number,
                    [k for k in got if got[k]!=result[k]])
        if fail is not None:
            require(result["fault"] and result["fault"][0]==fail,"fault phase",result["fault"])
            faults[hex(fail)]+=1
        else:
            require(not result["fault"],"unexpected read failure")
            if publish is None:
                # Signed nonpositive lengths bypass the loop. Only zero
                # implies begin==end. A negative length leaves begin at
                # row zero and the final one-sided comparison still runs.
                expected=bool(early) or ((kind,number)>=rows[0] if n<0
                                         else n>0 and (kind,number) in rows)
                require(result["regs"]["rax"]&255==expected,"membership",n,kind,number)
            if early or n<=0:
                require(all(pc not in (READ,0x14bd077) for pc,*_ in result["trace"]),"early read")
                reads=[pc for pc,*_ in result["trace"] if pc in (0x14bd097,0x14bd09f)]
                require(reads==([0x14bd097,0x14bd09f] if n<0 and not early else []),"final reads")
        visits.update(hex(pc) for pc,*_ in result["trace"] if pc in (READ,0x14bd077))
        totals[mode]+=1

    for n in (0,1,2,3,4,5,7,8,9,15,16,17,31,32,63,64,65,127,256,1024,4096):
        rows=sorted((rng.choice((-2147483648,-2,0,1,2,4,2147483647)),
                     rng.choice((0,1,123,0x80000000,0xffffffff))) for _ in range(n))
        for kind in (-2147483648,-2,0,1,2,3,2147483647):
            for number in (0,1,50,123,0x80000000,0xffffffff,rng.getrandbits(32)):
                case(rows,kind,number)
        for early in (1,2):
            case(rows,1,123,"early",early=early)
        if n:
            for at in (READ+4,0x14bd07c):
                for kind in (0,1,2):
                    case(rows,kind,123,"between",publish=at)
    for n in (-2147483648,-65536,-2,-1):
        for row in ((0,0xffffffff),(1,0),(1,1),(1,2),(2,0)):
            case([row],1,1,"negative",n=n)
        case([],1,1,"negative_fault",n=n,start=0,fail=0x14bd097)
        case([],1,1,"negative_fault",n=n,start=LOW-12,where=LOW,
             partial=pack("<I",1),fail=0x14bd09f)
    for n in (1,2,3,4,8,16,256,0x7fffffff):
        gap=(n//2)*16
        case([],1,2,"fault",n=n,start=blocks.END-gap-12,fail=READ)
        case([],1,2,"fault",n=n,start=LOW-gap-12,where=LOW,partial=pack("<I",2),fail=0x14bd077)
    return dict(cases=dict(totals),faults=dict(faults),field_visits=dict(visits))


def experiment(raw,folder):
    folder.mkdir(mode=0o700,parents=True)
    images={}
    result=dict(variants={},steps=iteration(),mutants={})
    for k in FLAGS:
        image=images[k]=assemble(raw,k)
        details=structure(raw,image,k)
        if k!="O":
            result["mutants"][k]=negative(image,k)
        for suffix,lo,hi in (("parent",BEGIN,END),("getters",ID,LIMIT)):
            (folder/f"{k}.{suffix}").write_bytes(image[lo:hi])
        result["variants"][k]=details|dict(image=sha256(image).hexdigest(),
                    parent=sha256(image[BEGIN:END]).hexdigest(),getters=sha256(image[ID:LIMIT]).hexdigest(),
                    changed=sum(a!=b for a,b in zip(raw[INIT:EXIT],image[INIT:EXIT],strict=True)))
    result["parent"]=compare_parents(images)
    (folder/"proof.json").write_text(json.dumps(result,sort_keys=True,indent=1)+"\n")
    return result


if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("stock",type=Path)
    cli.add_argument("output",type=Path)
    args=cli.parse_args()
    print(experiment(args.stock.read_bytes(),args.output)["parent"])
