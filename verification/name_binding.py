"""Independent load and transfer checks for each licensed local short implementation."""
from collections import Counter
from io import BytesIO
from pathlib import Path
from random import Random
import re
from struct import iter_unpack,pack,unpack_from
from unittest.mock import patch

from capstone import CS_GRP_CALL,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as uc

from benchmarks import name_chain as chain
from patcher import name_guard as guard
from . import blocks,inplace_closure as cfg,length_refinement as old,name_exact
from .register_machine import DIS,code_at
from .root_flow import require,take


ENTRY,PLT,CALL,HOT,SLOT=guard.ENTRY,guard.PLT,guard.CALL,guard.HOT,guard.SLOT
RESTART=0x1076213
LOAD=0x107621c


def check(image,d):
    s=d["symbols"]
    require(take(DIS,image,RESTART,"test rdx, rdx","je 0x10761d0","mov rdi, qword ptr [r14 + 0x20]",
                 "mov rsi, qword ptr [rsp + 0x60]",f"call {ENTRY:#x}","test eax, eax","jne 0x10761f7",
                 "jmp 0x10761d0")==0x107622c,"parent")
    require(take(DIS,image,PLT,"jmp qword ptr [rip + 0x3fc4e0a]")==PLT+6 and
            SLOT==PLT+6+0x3fc4e0a,"GOT reference")
    jump=f"jb {s['generic']:#x}"
    pc=take(DIS,image,ENTRY,"cmp ebx, 0x20",jump,"cmp rbp, 0x20",f"ja {s['generic']:#x}")
    require(pc==s["target"],"slot check")
    cold=f"jne {s['unknown']:#x}"
    pc=take(DIS,image,pc,f"mov rsi, qword ptr [rip + {SLOT-pc-7:#x}]","test rsi, rsi",
            f"je {s['unknown']:#x}","test sil, 0x3f",cold)
    require(pc==s["signature"],"alignment check")
    ref=guard.reference()
    for offset in range(0,62,4):
        count=min(4,62-offset)
        op=next(DIS.disasm(image[pc:pc+15],pc))
        # The operand at offset zero also intentionally uses a disp8.
        value=int.from_bytes(ref[offset:offset+count],"little")
        require(op.mnemonic=="cmp" and op.operands[0].size==count and
                op.operands[1].type==X86_OP_IMM and
                op.operands[1].imm%(1<<(8*count))==value and op.disp_size==1 and
                op.bytes[:op.disp_offset]==(b"\x81\x7e" if count==4 else b"\x66\x81\x7e") and
                op.disp==offset and op.imm_size==count,"guard word",offset)
        pc=take(DIS,image,pc+op.size,cold)
    require(pc==s["accepted"],"unaccounted signature")
    require(take(DIS,image,pc,"mov rsi, qword ptr [rsp + 0x68]","test rdx, rdx",
                 f"jmp {HOT:#x}")==s["unknown"] and
            take(DIS,image,s["unknown"],"mov rsi, qword ptr [rsp + 0x68]")==s["generic"] and
            take(DIS,image,s["generic"],"test rdx, rdx",f"jmp {PLT:#x}")==s["limit"] and
            image[s["limit"]:HOT]==b"\xcc"*(HOT-s["limit"]),"bad dispatch")
    k=d["key"]
    # Rebase the two explicit PC-relative fields to the earlier fixture
    # only after checking their true operation and true target here.
    addr=chain.ADDRESS[k]
    data=bytearray(image[HOT:d["stop"]])
    normalized={key:s[key]-HOT+addr for key in chain.SYMBOLS}
    if k=="P":
        r=s["again"]-8
        require(take(DIS,image,r,f"lea rax, [rip - {r+7-CALL-5:#x}]","push rax")==s["again"],
                "caller return address")
        data[r-HOT+3:r-HOT+7]=pack("<i",CALL+5-normalized["again"]+1)
    require(take(DIS,image,s["other"],f"jmp {PLT:#x}")==d["stop"]==s["other"]+5,"native fallthrough")
    data[-4:]=pack("<i",PLT-normalized["other"]-5)
    chain.check(k,bytes(data),normalized,ref)
    # The legacy parent accepts independent unsigned sizes and register values.
    old.original_loop(image[:CALL]+guard.link(CALL,b"\xe8",PLT)+image[CALL+5:])
    return name_exact.masks()


class Comparison:
    """Stop before either real callee. Do not dispatch an altered signature."""
    def __init__(self,image):
        vm=self.vm=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_64)
        a=blocks.B
        for p in (RESTART&-4096,ENTRY&-4096,PLT&-4096,SLOT&-4096):
            vm.mem_map(a+p,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
            vm.mem_write(a+p,image[p:p+4096])
        self.area=blocks.HEAP+0x2000
        vm.mem_map(self.area,4096,uc.UC_PROT_READ)
        vm.mem_map(blocks.SP&-4096,4096,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        vm.ctl_exits_enabled(True)
        vm.ctl_set_exits([a+PLT,a+HOT])
        vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,self.observe)
        self.blank=vm.context_save()

    def observe(self,vm,kind,addr,n,value,_):
        self.events.append((kind,addr,n))
        if addr==blocks.SP-8 and self.change:
            vm.mem_write(blocks.SP+0x60,pack("<Q",self.changed_key))
        if addr==blocks.B+SLOT and self.rebind:
            vm.mem_write(blocks.B+SLOT,pack("<Q",blocks.B+PLT+6))

    def run(self,n,size,addr,body,*,change=False,rebind=False):
        vm=self.vm
        vm.context_restore(self.blank)
        self.change,self.rebind=change,rebind
        self.changed_key=0xa8500011122
        g=blocks.registers(Random(27144646+n*33+size))
        g.update(rbx=n,rbp=size,r12=0,rdx=min(size,25),rsp=blocks.SP,r14=self.area+256)
        p=0x1d51fffe
        vm.mem_write(blocks.SP+0x60,pack("<Q",p))
        vm.mem_write(self.area+256+32,pack("<Q",0x9876234))
        vm.mem_write(blocks.B+SLOT,pack("<Q",addr))
        if body is not None:
            vm.mem_write(addr,bytes(body))
        for key,v in g.items():
            vm.reg_write(blocks.REG[key],v)
        self.events=[]
        vm.emu_start(blocks.B+RESTART,0,count=128)
        state={k:vm.reg_read(i) for k,i in blocks.REG.items()}
        dest=state.pop("rip")-blocks.B
        require(dest in (HOT,PLT) and state["rsp"]==blocks.SP-8 and
                bytes(vm.mem_read(blocks.SP-8,8))==pack("<Q",blocks.B+CALL+5),"call boundary")
        require(self.events[:3]==[(uc.UC_MEM_READ,g["r14"]+32,8),(uc.UC_MEM_READ,blocks.SP+96,8),
                                 (uc.UC_MEM_WRITE,blocks.SP-8,8)],"unmatched leading accesses")
        return dest,state,self.events[3:]


def machine(stock,product):
    old_ref,now=Comparison(stock),Comparison(product)
    data=guard.reference()
    base=now.area+512
    totals=Counter()
    def test(kind,n,key,addr,value,accept,length):
        t,r,tr=old_ref.run(n,key,addr,value)
        u,s,steps=now.run(n,key,addr,value)
        require(t==PLT and len(tr)==0 and r==s and u==(HOT if accept else PLT),
                "transfer",kind,n,key,hex(addr),u,[k for k in r if r[k]!=s[k]])
        expected=[]
        if n>=32 and key<=32:
            expected=[(uc.UC_MEM_READ,blocks.B+SLOT,8)]
            expected.extend((uc.UC_MEM_READ,addr+j,min(4,62-j)) for j in range(0,length,4))
            expected.append((uc.UC_MEM_READ,blocks.SP+0x60,8))
        require(expected==steps,"access scope",kind,steps)
        totals[kind]+=1
    for x in range(62):
        for bit in range(8):
            a=bytearray(data)
            a[x]^=1<<bit
            test("altered",67,27,base,a,False,x+1)
    for offset in range(0,4096,64):
        test("alignment",32,25,now.area+offset,data,True,62)
    for i in range(1,64):
        test("unaligned",32,32,base+i,data,False,0)
    for n in (1,2,31,32,33,2169,3320,0x7fffffff):
        for size in (*range(1,35),0x100000000,0xffffffffffffffff):
            valid=n>=32 and size<=32
            test("bounds",n,size,base,data,valid,62 if valid else 0)
        test("unresolved",n,27,blocks.B+PLT+6,None,False,0)
        test("null",n,27,0,None,False,0)
    # A hostile write to private storage after the normal operand load
    # is intentionally distinguished. It is not a supported stack history.
    _,a,_=old_ref.run(32,5,base,data,change=True)
    _,b,_=now.run(32,5,base,data,change=True)
    require([k for k in a if a[k]!=b[k]]==["rsi"] and b["rsi"]==now.changed_key,"stack negative")
    return dict(counts=totals,private_change="rsi")


def entries(image,d):
    """All candidate direct calls and branches entering either altered region."""
    elf=ELFFile(BytesIO(image))
    end=d["stop"]
    stream=code_at(image,(0x1076110,0x10762d3),(ENTRY,end))
    areas=((LOAD,CALL+5),(ENTRY,end))
    guarded={k for lo,hi in areas for k in range(lo,hi)}
    body={k for k in stream if k in guarded}
    inner={x for k,i in stream.items() for x in range(k+1,k+i.size)}
    accepted=set()
    for pc in body:
        op=stream[pc]
        branch=op.group(CS_GRP_JUMP)
        if branch or op.group(CS_GRP_CALL):
            require(op.operands[0].type==X86_OP_IMM,"indirect branch")
            dest=op.operands[0].imm
            if dest!=PLT:
                require((pc==CALL and dest==ENTRY) or (pc>=ENTRY and dest in body and dest>=ENTRY),
                        "bad transfer",hex(pc),hex(dest))
                accepted.add((pc,dest))
        if op.mnemonic not in ("jmp","ret","int3","call"):
            require(pc+op.size in body,"unexpected successor",hex(pc))
    seen=set()
    def examine(pc,to):
        if to not in guarded or pc in inner:
            return
        require((pc,to) in accepted,"other transfer",hex(pc),hex(to))
        seen.add((pc,to))
    for seg in elf.iter_segments():
        if seg["p_type"]!="PT_LOAD" or not seg["p_flags"]&1:
            continue
        lo=seg["p_vaddr"]
        hi=lo+seg["p_filesz"]
        require(lo==seg["p_offset"],"segment offsets")
        for hit in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]",image[lo:hi]):
            q=lo+hit.end()
            if q+4<=hi:
                examine(lo+hit.start(),q+4+unpack_from("<i",image,q)[0])
    for lo,hi in areas:
        for pc in range(lo-129,hi+127):
            if image[pc] in (*range(0x70,0x80),*range(0xe0,0xe4),0xeb):
                examine(pc,pc+2+unpack_from("b",image,pc+1)[0])
    require(seen==accepted,"missing direct branch",seen^accepted)
    symbols=[s["st_value"] for s in elf.get_section_by_name(".dynsym").iter_symbols()]
    require(guarded.isdisjoint(symbols) and elf["e_entry"] not in guarded,"other entry")
    for name in (".rela.dyn",".rela.plt"):
        for a,info,add in iter_unpack("<QQq",elf.get_section_by_name(name).data()):
            require(symbols[info>>32]+add not in guarded and
                    all(a<lo-7 or a>=hi for lo,hi in areas),"relocation",hex(a))
    return dict(edges=len(accepted),bytes=len(guarded),
                caller=cfg.frames(image,dict(chain=("names",LOAD,CALL+5,0,0))))


def negatives(image,d):
    expected=bytearray(image)
    s=d["symbols"]
    caught=0
    for pc in (CALL+1,ENTRY+2,s["target"]+3,s["accepted"],s["unknown"]+4,s["generic"],s["load_row"],
               s["load_key"],s["again"],s["reload_text"],s["exhausted"],s["other"]+1):
        expected[pc]^=1
        try:
            check(bytes(expected),d)
        except ValueError:
            caught+=1
        else:
            raise ValueError("accepted name variant",hex(pc))
        expected[pc]^=1
    return caught
