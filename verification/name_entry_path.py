"""Check threshold paths, original clamp flags, and every literal read used by the guarded loop."""
from collections import Counter
from io import BytesIO
from random import Random
from struct import pack

from capstone import CS_GRP_CALL,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM,X86_REG_RIP
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import name_entry as route,name_guard as gate
from . import blocks,fixed_predicates,length_refinement,name_chain_step,scan_refinement as scan
from .root_flow import take,require
from .register_machine import DIS,code_at


FIRST=0x1076200
NEXT=0x10761f7
MISS=0x1076240
CLAMP=0x10761d0
HIT=0x1076230
RETURN=gate.CALL+5
ROW=["mov r14, qword ptr [r13 + r12*8]","mov rdx, qword ptr [r14 + 0x28]",
     "mov r15, rdx","sub r15, rbp","cmova rdx, rbp","test rdx, rdx"]
ADVANCE=["add r12, 1","cmp rbx, r12",f"je {MISS:#x}"]


def symbolic():
    common="""
    (reset)(set-logic QF_BV)
    (declare-const delta (_ BitVec 64))
    (declare-const n (_ BitVec 64))
    (declare-const i (_ BitVec 64))
    (define-fun lo () (_ BitVec 64) #xffffffff80000000)
    (define-fun hi () (_ BitVec 64) #x000000007fffffff)
    (define-fun cut ((v (_ BitVec 64))) (_ BitVec 64)
       (ite (bvsge v hi) hi v))
    (define-fun pre () (_ BitVec 64)
       (ite (bvslt delta #xffffffff80000001) lo delta))
    (define-fun fresh () (_ BitVec 64)
       (ite (bvslt delta lo) lo delta))
    (assert (and (bvugt n (_ bv0 64)) (bvule n (_ bv2147483647 64)) (bvult i n)))
    """
    questions=dict(lower="(distinct pre fresh)",clamp="(distinct (cut pre) (cut fresh))",
        complement="(distinct ((_ zero_extend 32) (bvnot ((_ extract 31 0) lo))) hi)",
        threshold="(xor (bvuge n (_ bv32 64)) (bvuge ((_ extract 31 0) n) (_ bv32 32)))",
        visited="(xor (= i (_ bv15 64)) (= ((_ extract 31 0) i) (_ bv15 32)))",
        negative_unsigned="(distinct pre (ite (bvult delta lo) lo delta))",
        negative_low="(and (distinct i (_ bv15 64)) (= ((_ extract 7 0) i) #x0f))")
    solver=fixed_predicates.Solver()
    try:
        result={}
        for k,v in questions.items():
            ask=common+"(assert "+v+") (check-sat)"
            answer=solver.run(solver.ctx,ask.encode()).decode().strip()
            require(answer==("sat" if k.startswith("negative") else "unsat"),"clamp proof",k,answer)
            result[k]=answer
        return result
    finally:
        solver.close()


def inspect(stock,image,d):
    length_refinement.original_loop(stock)
    s=d["symbols"]
    h=d["key"]=="H"
    cond=f"je {s['clamp']:#x}"
    branch=f"jne {NEXT if h else s['selection']:#x}"
    prefix=["cmp ebx, 0x20",f"jae {route.START:#x}"] if h else []
    require(take(DIS,image,route.SITE,*prefix,"xor r12d, r12d",f"jmp {FIRST:#x}",
                 *([] if h else ["nop"]))==s["clamp"],"table selection")
    require(take(DIS,image,s["clamp"],"mov rax, 0xffffffff80000000","cmp r15, rax","cmovl r15, rax",
                 "not eax","cmp r15, rax","cmovge r15d, eax","test r15d, r15d",f"je {HIT:#x}")==s["selection"],
            "different clamp")
    body=["nop dword ptr [rax]"] if h else ["cmp r12d, 0xf",f"je {route.START:#x}","nop"]
    require(take(DIS,image,s["selection"],*body)==NEXT and take(DIS,image,NEXT,*ADVANCE)==FIRST,
            "delayed gate")
    require(take(DIS,image,FIRST,*ROW,cond,"mov rdi, qword ptr [r14 + 0x20]","mov rsi, qword ptr [rsp + 0x60]",
                 f"call {gate.PLT:#x}","test eax, eax",branch,f"jmp {s['clamp']:#x}","nop dword ptr [rax]")==HIT,
            "moved call")
    require(take(DIS,image,route.START,*(["xor r12d, r12d"] if h else ADVANCE))==s["first_row"] and
            take(DIS,image,s["remaining"],*ADVANCE)==s["load_row"],"advance")
    for pre,stop in (("first","gate"),("load","compare")):
        require(take(DIS,image,s[pre+"_row"],ROW[0])==s[pre+"_len"] and
                take(DIS,image,s[pre+"_len"],*ROW[1:],cond)==s[pre+"_text"] and
                take(DIS,image,s[pre+"_text"],"mov rdi, qword ptr [r14 + 0x20]")==s[stop],"row walk")
    alt=hex(s["slow"])
    pc=take(DIS,image,s["gate"],"cmp rbp, 0x20","ja "+alt)
    pc=take(DIS,image,pc,f"mov rsi, qword ptr [rip + {gate.SLOT-pc-7:#x}]","test rsi, rsi",
            "je "+alt,"test sil, 0x3f","jne "+alt)
    require(pc==s["sig"],"bad alignment")
    verified=gate.reference()
    for j in range(0,62,4):
        op=next(DIS.disasm(image[pc:pc+15],pc))
        size=min(62-j,4)
        require(op.mnemonic=="cmp" and op.operands[1].type==X86_OP_IMM and
                op.operands[0].size==size==op.imm_size and op.disp==j and
                op.bytes[:op.imm_offset]==(b"\x81\x3e" if j==0 else
                    (b"\x66" if j==60 else b"")+b"\x81\x7e"+bytes([j])) and
                op.bytes[-size:]==verified[j:j+size],"wrong target bytes",j)
        pc=take(DIS,image,pc+op.size,"jne "+alt)
    require(take(DIS,image,pc,"test rdx, rdx",f"jmp {s['compare']:#x}")==s["slow"],"incorrect match")
    pc=take(DIS,image,s["slow"],"test rdx, rdx","jmp 0x107621c")
    require(image[pc:s["remaining"]]==b"\xcc"*(s["remaining"]-pc),"unknown padding")
    pc=take(DIS,image,s["compare"],"mov rsi, qword ptr [rsp + 0x60]")
    require(take(DIS,image,pc,f"lea rax, [rip - {pc+7-RETURN:#x}]","push rax")==s["again"],"wrong return")
    pc=s["again"]
    require(image[pc:pc+31]==verified[10:41] and s["vector_key"]==pc+14 and s["vector_text"]==pc+20,
            "different comparison")
    require(take(DIS,image,pc+31,"test eax, eax",f"je {s['unstack']:#x}","bsf eax, eax")==s["reload_key"] and
            take(DIS,image,s["reload_key"],"movzx ecx, byte ptr [rsi + rax]")==s["reload_text"] and
            take(DIS,image,s["reload_text"],"movzx eax, byte ptr [rdi + rax]","sub eax, ecx")==s["unstack"],
            "different reread")
    require(take(DIS,image,s["unstack"],"cmp qword ptr [rsp], 0","lea rsp, [rsp + 8]")==s["released"] and
            take(DIS,image,s["released"],"test eax, eax",f"jne {s['remaining']:#x}",f"jmp {s['clamp']:#x}")==
            d["stop"],"wrong continuation")
    return dict(sizes=symbolic(),step=name_chain_step.proof())


class Trial:
    """Run actual arithmetic and all entry conditions but stop before the AVX-512 body."""
    def __init__(self,image):
        vm=self.vm=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        base=blocks.B
        for page in (gate.PLT,gate.SLOT,route.SITE,route.START):
            page&=-4096
            vm.mem_map(base+page,4096,uc.UC_PROT_EXEC|uc.UC_PROT_READ)
            vm.mem_write(base+page,image[page:page+4096])
        vm.mem_map(blocks.HEAP,16384)
        vm.mem_map(blocks.SP&-4096,4096)
        vm.ctl_exits_enabled(True)
        self.exits=None
        self.blank=vm.context_save()
        vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.watch)

    def watch(self,vm,kind,addr,size,value,_):
        self.log.append((kind,addr,size))

    def run(self,begin,ends,state):
        vm=self.vm
        vm.context_restore(self.blank)
        if ends!=self.exits:
            if self.exits is not None:
                vm.ctl_remove_cache(blocks.B+route.SITE-8,blocks.B+HIT)
                vm.ctl_remove_cache(blocks.B+route.START,blocks.B+0x382a000)
            vm.ctl_set_exits([blocks.B+x for x in ends])
            self.exits=ends
        for k,v in (blocks.registers(Random(27144646))|state).items():
            vm.reg_write(blocks.REG[k],v)
        self.log=[]
        vm.emu_start(blocks.B+begin,0,count=220)
        current={k:vm.reg_read(i) for k,i in blocks.REG.items()}
        stop=current.pop("rip")-blocks.B
        require(stop in ends,"unexpected stop",hex(stop))
        return stop,current,self.log


def clamp(old,new,d):
    count=0
    for x in (0,1,2,0x7ffffffe,0x7fffffff,0x80000000,0x8000000000000000,0xffffffffffffffff,
              0xffffffff7fffffff,0xffffffff80000000,0xffffffff80000001,0xffffffff80000002):
        for i in (0,1,14,15,16,31,33):
            s=dict(r12=i,rbx=i+2,r15=x)
            a=old.run(CLAMP,(FIRST,HIT),s)
            b=new.run(d["symbols"]["clamp"],(FIRST,HIT,d["symbols"]["first_row"]),s)
            require(a[1:]==b[1:] and (a[0]==HIT)==(b[0]==HIT),"length path",x,i,a[0],b[0])
            count+=1
    return count


def replay(stock,image,d):
    a,b=Trial(stock),Trial(image)
    num=clamp(a,b,d)
    h=d["key"]=="H"
    loc=d["symbols"]
    caller=blocks.SP
    base=blocks.HEAP
    text=base+0x2000
    obj=base+0x900
    name=base+0x1000
    key=base+0x1100
    operand=gate.reference()
    total=Counter()
    for vm in (a.vm,b.vm):
        vm.mem_write(base,pack("<Q",obj)*80)
        vm.mem_write(caller+0x60,pack("<Q",key))
    def test(kind,count,idx,klen,length,target,body,admitted):
        for vm in (a.vm,b.vm):
            vm.mem_write(obj+32,pack("<QQ",name,length))
            vm.mem_write(blocks.B+gate.SLOT,pack("<Q",target))
            vm.mem_write(text,bytes(body))
        s=dict(r12=idx,rbx=count,rbp=klen,rax=1,r13=base)
        src=route.SITE if h else RETURN
        left,x,trace=a.run(src,(gate.PLT,MISS,CLAMP),s)
        right,y,log=b.run(src,(gate.PLT,MISS,loc["clamp"],loc["again"]),s)
        if left==gate.PLT:
            require(right==(loc["again"] if admitted else gate.PLT),"dispatch",kind,count,idx,klen,hex(right))
            if admitted:
                require(y.pop("rax")==blocks.B+RETURN and x.pop("rax")==1,"saved return pointer")
            require(bytes(b.vm.mem_read(caller-8,8))==pack("<Q",blocks.B+RETURN),"return word")
        else:
            require(right==(MISS if left==MISS else loc["clamp"]),"zero bound")
        kept=[item for item in log if item[1]!=blocks.B+gate.SLOT and not text<=item[1]<text+62]
        require(trace==kept and x==y,"parent observation",kind,count,idx,klen,[r for r in x if x[r]!=y[r]])
        total[kind]+=1
    for n in (1,2,15,16,17,31,32,33,64,0x7fffffff):
        for i in ((0,) if h else sorted({0,min(14,n-1),min(15,n-1),min(16,n-1)})):
            for k in (0,1,27,32,33,2**64-1):
                for v in (0,1,32,65,2**63):
                    admit=(n>=32 if h else i==15 and n>16) and 0<k<=32 and v>0
                    test("length",n,i,k,v,text,operand,admit)
    for pos in range(62):
        for bit in range(8):
            broken=bytearray(operand)
            broken[pos]^=1<<bit
            test("different_code",65,15,25,14,text,broken,False)
    for target in (blocks.B+gate.PLT+6,0,*range(text+1,text+64)):
        test("other",65,15,25,14,target,operand,False)
    return dict(counts=total,clamp=num)


def added_references(image,d):
    """Read the new ranges at their own entry points, excluding no real operands."""
    code=code_at(image,(route.SITE,HIT),(route.START,d["stop"]))
    uses=[]
    for pc,i in code.items():
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                uses.append((pc,i.mnemonic,pc+i.size+op.mem.disp,op.size))
    require(len(uses)==2 and uses[0][1:]==("mov",gate.SLOT,8) and
            uses[1]==(d["symbols"]["again"]-8,"lea",RETURN,8),"new references",uses)
    return uses


def edges(image,d):
    site=route.SITE
    end=d["stop"]
    elf=ELFFile(BytesIO(image))
    stream=code_at(image,(0x1076110,0x10762d3),(route.START,end))
    protected={k for k in stream if site<=k<HIT or route.START<=k<end}
    allowed=set()
    for pc in protected:
        op=stream[pc]
        if op.group(CS_GRP_CALL):
            require(pc==gate.CALL and op.operands[0].imm==gate.PLT,"changed call")
        elif op.group(CS_GRP_JUMP):
            require(op.operands[0].type==X86_OP_IMM and op.operands[0].imm in protected|{MISS,HIT},"jump")
            if op.operands[0].imm in protected:
                allowed.add(pc)
        else:
            require(not op.group(CS_GRP_RET),"early return")
    stats=scan.direct(image,elf,stream,protected,allowed)
    require(stats["edges"]==len(allowed),"unobserved branch")
    return stats
