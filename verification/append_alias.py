"""Scalar copy/merge, including both native insertion callees.

Model nonnegative vector lengths below their signed capacities, valid inline
or external storage, a private frame, and normal sequential execution. Payload
addresses are *not* required to be disjoint. Compare the order of public byte
writes and intervening amount loads. This projection deliberately does not
claim identical store granularity or atomicity. Grouped copy has a different
ordering and is checked separately.
"""
import argparse
from dataclasses import dataclass, replace
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

import patcher

from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

if __package__:
    from patcher import build as patch
    from .contracts import register
    from .search import verify as verify_search
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from blocks import patch
    from contracts import register
    from search import verify as verify_search

dis = Cs(CS_ARCH_X86,CS_MODE_64)
dis.detail = True


def check(predicate,message):
    if not predicate:
        raise ValueError(message)


@dataclass(frozen=True)
class Expr:
    """base + coefficient * current_length + constant, in bytes or elements."""
    base: str = ""
    index: str = ""
    coefficient: int = 0
    constant: int = 0

    def plus(self,n):
        return replace(self,constant=self.constant+n)

    def scaled(self,n):
        check(not self.base,"scaled pointer")
        return Expr("",self.index,self.coefficient*n,self.constant*n)

    def add(self,other):
        check(not (self.base and other.base or self.index and other.index),"non-affine address")
        return Expr(self.base or other.base,self.index or other.index,
                    self.coefficient+other.coefficient,self.constant+other.constant)


D,STACK,SOURCE,KEYS,ROWS = map(Expr,("object","stack","source","keys","rows"))
K,R = (Expr("",name,1) for name in ("key_count","row_count"))
KC,RC = Expr("key_capacity"),Expr("row_capacity")
KEY = tuple(f"id{i}" for i in range(4))
AMOUNT = tuple(f"value{i}" for i in range(8))
ROW = AMOUNT+KEY+tuple(f"pad{i}" for i in range(4))
TAIL = ((K,KC),(R,RC))
SITES = {"copy":(0xA2AE3B,0xA2AE5F,0xA2AE43),"merge":(0xA37D20,0xA37D51,0xA37D25)}


def narrow(value,width):
    """Every scalar length fits signed 32 bits before and after increment."""
    if isinstance(value,tuple):
        check(len(value)>=width,"truncated value")
        return value[:width]
    if width==4:
        if value not in (KC,RC):
            check(isinstance(value,Expr) and not value.base and value.coefficient==1
                  and value.constant in (0,1),"unsafe signed extension")
            # 0 <= current < capacity <= INT32_MAX, so even +1 cannot wrap.
            check(0<=value.constant and 0x7ffffffe+value.constant<=0x7fffffff,"length overflow")
    else:
        check(width==8,"unsupported pointer width")
    return value


def bytes_at(address,width,value):
    if isinstance(value,Expr):
        value = tuple((value,i) for i in range(width))
    check(len(value)==width,"store width")
    return [("write",address.plus(i),v) for i,v in enumerate(value)]


class Tail:
    """Small instruction subset. Fail closed on a new branch or operand form."""

    def __init__(self,mode,patched):
        self.merge = mode=="merge"
        self.patched = patched
        self.regs = dict(rsp=STACK,r14=SOURCE)
        if self.merge:
            self.regs["rsi"] = K
        else:
            self.regs["xmm0"] = ROW
        self.regs["r12" if self.merge else "rbp"] = D
        self.slot = {(D.plus(off),width):value for off,width,value in (
            (16,8,KEYS),(24,4,KC),(28,4,K),(56,8,ROWS),(64,4,RC),(68,4,R))}
        if self.merge:
            frame = [(24,4,KEY),(80,8,D.plus(8)),(72,8,D.plus(48))]
        else:
            frame = [(12,4,KEY),(64,8,D.plus(8)),(56,8,D.plus(48))]
            if not patched:
                frame.append((16,16,ROW))
        self.slot.update({(STACK.plus(off),width):value for off,width,value in frame})
        self.events = []
        self.widths = []
        self.compared = []
        self.guards = []
        self.calls = []
        self.returns = []
        self.reads = 0
        self.visited = set()

    def addr(self,i,operand):
        mem = operand.mem
        check(not mem.segment and i.addr_size==8,"address mode")
        result = Expr(constant=mem.disp)
        if mem.base:
            result = result.add(self.regs[i.reg_name(mem.base)])
        if mem.index:
            result = result.add(self.regs[i.reg_name(mem.index)].scaled(mem.scale))
        return result

    def read(self,i,op):
        width = op.size
        if op.type==X86_OP_REG:
            return narrow(self.regs[register(i.reg_name(op.reg))],width)
        if op.type==X86_OP_IMM:
            return op.imm
        check(op.type==X86_OP_MEM,"read form")
        addr = self.addr(i,op)
        if addr==SOURCE:
            check(self.merge and width==8 and not self.reads,"unexpected amount load")
            self.events.append(("read",addr,width))
            self.reads += 1
            return AMOUNT
        check((addr,width) in self.slot,("unknown load",hex(i.address),addr,width))
        return self.slot[addr,width]

    def write(self,i,op,value):
        width = op.size
        if op.type==X86_OP_REG:
            reg = register(i.reg_name(op.reg))
            value = narrow(value,width)
            if width==4 and isinstance(value,tuple):
                value += (0,)*4
            self.regs[reg] = value
            return
        check(op.type==X86_OP_MEM,"write form")
        address = self.addr(i,op)
        if address.base=="stack":
            check(self.merge and address==STACK.plus(40) and width==8,"private spill")
            self.slot[address,width] = value
            return
        if address.base=="object":
            check(address in (D.plus(28),D.plus(68)) and width==4,"header write")
            self.slot[address,width] = value
        else:
            check(address.base in ("keys","rows"),"payload write")
        self.widths.append(width)
        if isinstance(value,int):
            value = tuple(value.to_bytes(width,"little"))
        self.events.extend(bytes_at(address,width,value))

    def push(self,value):
        addr = self.regs["rsp"].plus(-8)
        check(addr.base=="stack" and not addr.index and addr.constant<0,"frame escaped")
        self.regs["rsp"] = addr
        self.slot[addr,8] = value

    def pop(self):
        addr = self.regs["rsp"]
        self.regs["rsp"] = addr.plus(8)
        return self.slot.pop((addr,8))

    def walk(self,data,mode,guard=None):
        pc,end,miss = SITES[mode]
        prior = {reg:self.regs.setdefault(reg,Expr(reg)) for reg in
                 ("rsp","rbp","rbx","r12","r13","r14","r15","rax")}
        cmp_end = None
        while pc!=end:
            if guard and pc == guard["start"]:
                # The separately verified guard only clobbers r8-r11 and flags.
                pc = guard["end"]
                cmp_end = None
                for reg in ("r8","r9","r10","r11"):
                    self.regs.pop(reg, None)
            check(pc not in self.visited and len(self.visited)<160,("unexpected loop",hex(pc)))
            self.visited.add(pc)
            i = next(dis.disasm(data[pc:pc+15],pc))
            pc += i.size
            op,args = i.mnemonic,i.operands
            if op in ("mov","movups","movsxd"):
                self.write(i,args[0],self.read(i,args[1]))
            elif op=="lea":
                self.write(i,args[0],self.addr(i,args[1]))
            elif op in ("inc","add","sub","shl"):
                cur = self.read(i,args[0])
                inc = 1 if op=="inc" else self.read(i,args[1])
                if op=="shl":
                    check(args[0].size==8 and inc==4,"shift width")
                    result = cur.scaled(1<<inc)
                elif isinstance(inc,Expr):
                    check(op=="add","pointer arithmetic")
                    result = cur.add(inc)
                else:
                    result = cur.plus(-inc if op=="sub" else inc)
                self.write(i,args[0],result)
            elif op=="push":
                self.push(self.read(i,args[0]))
            elif op=="pop":
                self.write(i,args[0],self.pop())
            elif op=="call":
                check(args[0].type==X86_OP_IMM,"indirect helper")
                self.calls.append(args[0].imm)
                self.push(pc)
                pc = args[0].imm
            elif op=="ret":
                check(not args,"ret adjustment")
                pc = self.pop()
                self.returns.append(pc)
            elif op=="jmp":
                check(args[0].type==X86_OP_IMM,"indirect exit")
                pc = args[0].imm
            elif op=="cmp":
                comparison = tuple(self.read(i,arg) for arg in args)
                cmp_end = pc
            elif op in ("je","jne","jae"):
                check(cmp_end==i.address,"stale comparison")
                if op=="je":
                    check(comparison[0]==comparison[1],"non-empty shift loop")
                    self.compared.append(comparison[0])
                    pc = args[0].imm
                else:
                    check((op=="jae")==self.patched and args[0].size==8,"unexpected guard")
                    self.guards.append(comparison)
                    if self.patched:
                        check(not self.events and not self.calls,"late fallback")
                        fallback = guard["miss"] if guard else (miss if self.merge else 0x38296B9)
                        check(args[0].imm==fallback and self.regs["rsi"]==K,"fallback state")
                        check(self.regs["rdi"]==D.plus(8) if self.merge else self.regs["xmm0"]==ROW,
                              "fallback argument")
                    else:
                        pc = args[0].imm
            else:
                raise ValueError("unsupported instruction",hex(i.address),op)
        check(tuple(self.guards)==TAIL,"capacity guards")
        check(self.calls==([] if self.patched else [0xA2B210,0xA381C0 if self.merge else 0xA2B3B0])
              and len(self.calls)==len(self.returns),"wrong helpers")
        check(len(self.compared)==(0 if self.patched else 2),"missing tail checks")
        for reg,value in prior.items():
            if reg!="rax" and not (self.merge and reg=="rbx"):
                check(self.regs[reg]==value,("callee saved",reg))
        return self


def scalar(original,product,mode,guard=None):
    left = Tail(mode,False).walk(original,mode)
    right = Tail(mode,True).walk(product,mode,guard)
    # This is an ordered trace, not a set. In particular an amount may
    # come from the very key slot or length field just overwritten.
    expected = bytes_at(KEYS.add(K.scaled(4)),4,KEY)+bytes_at(D.plus(28),4,K.plus(1))
    if mode=="merge":
        expected.append(("read",SOURCE,8))
    row = AMOUNT+KEY+(0,)*4 if mode=="merge" else ROW
    expected += bytes_at(ROWS.add(R.scaled(16)),16,row)+bytes_at(D.plus(68),4,R.plus(1))
    check(left.events==right.events==expected,"ordered scalar effects")
    if guard:
        check(left.widths == right.widths, ("ordered store widths", mode))
        return dict(helpers=[hex(x) for x in left.calls], stores=left.widths,
                    public_write_bytes=28, amount_after_bytes=8 if mode=="merge" else None)
    return dict(helpers=[hex(x) for x in left.calls],native_instructions=len(left.visited),
                v9_instructions=len(right.visited),native_stores=left.widths,v9_stores=right.widths,
                public_write_bytes=28,amount_after_bytes=8 if mode=="merge" else None)


def sequence(data,start,*expected):
    """Check a straight instruction interval, including all named exits."""
    code = dis.disasm(data[start:start+15*len(expected)],start)
    for text in expected:
        op = next(code)
        check((op.mnemonic+" "+op.op_str).rstrip()==text,("instruction",hex(op.address),text))
    return op.address+op.size


def callers(data,patched,v11=False):
    # Copy spills two subobject pointers. The guard reads use a key derived
    # from the same record saved for a possible slow helper call.
    sequence(data,0xA2AD20,"lea rax, [rbp + 8]","mov qword ptr [rsp + 0x40], rax",
             "mov dword ptr [rbp + 0x1c], 0")
    sequence(data,0xA2AD77,"lea rax, [rbp + 0x30]","mov qword ptr [rsp + 0x38], rax",
             "mov dword ptr [rbp + 0x44], 0")
    extract = (["movhlps xmm1, xmm0","movd ecx, xmm1","movsxd rcx, ecx"] if patched and v11 not in patcher.STACK_BUILDS else
               ["movaps xmmword ptr [rsp + 0x10], xmm0","movsxd rcx, dword ptr [rsp + 0x18]"])
    after = sequence(data,0xA2AE0D,"mov rcx, qword ptr [r14 + 0x38]",
                     "movups xmm0, xmmword ptr [rcx + r13]",*extract,
                     "mov dword ptr [rsp + 0xc], ecx","imul rcx, rcx, 0xb0",
                     "mov ecx, dword ptr [rax + rcx + 0x9c]","test ecx, r15d",
                     "je 0xa2ae00","and ecx, ebx","jne 0xa2ae00")
    check(after==SITES["copy"][0],"unexpected copy entry")
    if patched and not v11:
        sequence(data,0x38296B9,"movaps xmmword ptr [rsp + 0x10], xmm0",
                 "mov rdi, qword ptr [rsp + 0x40]","jmp 0xa2ae43")
    sequence(data,0xA37DDE,"jmp 0xa37d20")


def same_object(original,product,*,precise=False):
    """On exact identity no disjointness of input and output is needed."""
    for data in (original,product):
        # RBP == R14. After each clear the immediately reloaded count is
        # zero. Both signed capacity tests succeed. The loop is unreachable.
        sequence(data,0xA2ACB0,"push rbp","push r15","push r14","push r13","push r12","push rbx",
                 "sub rsp, 0x48","mov ebx, r8d","mov r15d, ecx","mov qword ptr [rsp + 0x30], rdx",
                 "mov r14, rsi","mov rbp, rdi","mov al, byte ptr [rsi + 0xb0]",
                 "mov byte ptr [rdi + 0xb0], al","mov eax, dword ptr [rsi + 0xa8]",
                 "mov dword ptr [rdi + 0xa8], eax","mov rdi, qword ptr [rsi + 0xa0]",
                 "cmp rdi, qword ptr [rbp + 0xa0]","je 0xa2ad13")
        sequence(data,0xA2AD13,"mov eax, dword ptr [r14 + 0xac]",
                 "mov dword ptr [rbp + 0xac], eax")
        sequence(data,0xA2AD29,"mov dword ptr [rbp + 0x1c], 0",
                 "mov r13d, dword ptr [r14 + 0x1c]","mov eax, dword ptr [rbp + 0x18]",
                 "cmp eax, r13d","jge 0xa2ad77")
        sequence(data,0xA2AD80,"mov dword ptr [rbp + 0x44], 0",
                 "mov r12d, dword ptr [r14 + 0x44]","mov eax, dword ptr [rbp + 0x40]",
                 "cmp eax, r12d","jge 0xa2add8")
        sequence(data,0xA2ADD8,"test r12d, r12d","jle 0xa2afa8")
        # RBX == R12 after the native callback. If keys[i] == rows[i].id
        # and both lengths are n, every enabled i < n has a hit at j <= i.
        # The only hit write spans [16*j,16*j+8), never any row ID. Thus
        # the premise survives advancing to i+1 even with duplicate keys.
        sequence(data,0xA37C90,"push rbp","push r15","push r14","push r13","push r12","push rbx",
                 "sub rsp, 0x58","mov r13d, r9d","mov ebp, r8d","mov qword ptr [rsp + 0x30], rcx",
                 "mov r14, rdx","mov rbx, rsi","mov r12, rdi","mov rax, qword ptr [rsi]",
                 "mov rdi, rsi","call qword ptr [rax + 0x48]","test al, al","jne 0xa37f5a")
        sequence(data,0xA37CC3,"movsxd r15, dword ptr [rbx + 0x44]","test r15, r15",
                 "je 0xa37f5a","mov qword ptr [rsp + 0x40], r14","and ebp, dword ptr [r12 + 0xac]",
                 "mov qword ptr [rsp + 0x38], rbx","mov r14, qword ptr [rbx + 0x38]",
                 "shl r15, 4","mov rax, qword ptr [rip + 0x3d8f847]",
                 "cmp qword ptr [rsp + 0x30], 0x186a0","jne 0xa37df1","add r15, r14",
                 "lea rcx, [r12 + 8]","mov qword ptr [rsp + 0x50], rcx",
                 "lea rcx, [r12 + 0x30]","mov qword ptr [rsp + 0x48], rcx",
                 "xor r8d, r8d","jmp 0xa37d7e")
        end = sequence(data,0xA37D71,"add r14, 0x10","cmp r14, r15","je 0xa37e41",
                 "movsxd rcx, dword ptr [r14 + 8]","imul rdx, rcx, 0xb0",
                 "mov edx, dword ptr [rax + rdx + 0x9c]","test edx, ebp","je 0xa37d71",
                 "mov esi, edx","and esi, r13d","jne 0xa37d71","mov r8b, 1",
                 "test dword ptr [r12 + 0xac], edx","je 0xa37d71",
                 "mov dword ptr [rsp + 0x18], ecx","mov esi, dword ptr [r12 + 0x1c]",
                 "test esi, esi","jle 0xa37d20","mov rdi, qword ptr [r12 + 0x10]",
                 "lea rbx, [rsi*4]","xor edx, edx","nop dword ptr [rax + rax]")
        check(end==patch.SITES["combine"][1],"merge loop entry")
        sequence(data,0xA37DE3,"mov rcx, qword ptr [r12 + 0x38]","mov rsi, qword ptr [r14]",
                 "add qword ptr [rcx + rdx*4], rsi","jmp 0xa37d71")
    loop = verify_search(dis,original,product,patch.SITES["combine"],precise=precise)
    check((loop.base,loop.offset,loop.limit,loop.key,loop.step,loop.hit,loop.miss)==
          ("rdi","rdx","rbx","ecx",4,0xA37DE3,0xA37D20),"merge search")
    return dict(copy_skip="0xa2afa8",unit_merge_hit=hex(loop.hit),amount_bytes=[0,8],id_bytes=[8,12])


def cleanup_order(data):
    """On every normal return, reload both pointers from the original RDI."""
    entry = 0xA25610
    sequence(data,entry,"push r15","push r14","push r13","push r12","push rbx",
             "sub rsp, 0x20","mov r14, rdi")
    code = {i.address:i for i in dis.disasm(data[entry:0xA257D6],entry)}
    pending = [(entry,0)]
    visited = set()
    while pending:
        pc,stage = pending.pop()
        if (pc,stage) in visited:
            continue
        visited.add((pc,stage))
        check(pc in code,"unexpected destructor exit")
        i = code[pc]
        if pc in (0xA25751,0xA25796):
            check(pc==(0xA25751,0xA25796,None)[stage],"destructor load bypass or repetition")
            stage += 1
        if pc not in (0xA2561D,0xA257D1):
            check(not any(register(i.reg_name(r))=="r14" for r in i.regs_access()[1]),
                  "destructor lost receiver")
        if i.mnemonic=="ret":
            check(pc==0xA257D5 and stage==2,"destructor bypass")
            continue
        if i.group(CS_GRP_JUMP):
            check(i.operands[0].type==X86_OP_IMM and entry+16<=i.operands[0].imm<0xA257D1,
                  "unreviewed destructor jump")
            pending.append((i.operands[0].imm,stage))
        if i.mnemonic!="jmp":
            pending.append((pc+i.size,stage))
    check((0xA257D5,2) in visited,"destructor did not return")


def ownership(data):
    """A well-formed owning array must be individually releasable.

    This is a conditional lifetime argument. A transient borrowed or forged
    header not valid for destruction is not justified by the destructor.
    """
    elf = ELFFile(io.BytesIO(data))
    plt = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(plt["sh_link"])
    for pc,name in ((0x801660,"_ZdaPv"),(0x802200,"_Znam")):
        op = next(dis.disasm(data[pc:pc+15],pc))
        check(op.mnemonic=="jmp" and op.op_str.startswith("qword ptr [rip + "),"allocator PLT")
        rel, = [r for r in plt.iter_relocations() if r["r_offset"]==pc+op.size+op.disp]
        check(rel["r_info_type"]==7 and symbols.get_symbol(rel["r_info_sym"]).name==name,
              ("allocator symbol",name))
    # Fresh CModifier, followed by the normal copy call with these exact
    # inline pointers and capacities. Both heap alternatives allocate arrays.
    sequence(data,0xA3E991,"lea rax, [rip + 0x3ab2908]","mov qword ptr [rdi], rax",
             "mov qword ptr [rdi + 0x18], 4","lea rax, [rip + 0x3ab298e]",
             "mov qword ptr [rdi + 8], rax","lea rax, [rdi + 0x20]",
             "mov qword ptr [rdi + 0x10], rax","mov qword ptr [rdi + 0x40], 4",
             "lea rax, [rip + 0x3ab29c3]","mov qword ptr [rdi + 0x30], rax",
             "lea rax, [rdi + 0x48]","mov qword ptr [rdi + 0x38], rax",
             "lea r14, [rdi + 0x88]","lea rax, [rip + 0x3ab2a41]","mov qword ptr [rdi + 0x88], rax")
    sequence(data,0xA2AD53,"lea rdi, [r13*4]","call 0x802200","mov r12, rax",
             "mov rax, qword ptr [rbp + 8]","mov rdi, qword ptr [rsp + 0x40]",
             "call qword ptr [rax + 0x20]","mov qword ptr [rbp + 0x10], r12",
             "mov dword ptr [rbp + 0x18], r13d")
    sequence(data,0xA2ADAE,"mov rdi, r13","shl rdi, 4","call 0x802200",
             "mov qword ptr [rsp + 0x28], rax","mov rax, qword ptr [rbp + 0x30]",
             "mov rdi, qword ptr [rsp + 0x38]","call qword ptr [rax + 0x20]",
             "mov rax, qword ptr [rsp + 0x28]","mov qword ptr [rbp + 0x38], rax",
             "mov dword ptr [rbp + 0x40], r13d")
    def target(pc):
        ins = next(dis.disasm(data[pc:pc+15],pc))
        return pc+ins.size+ins.disp
    keys,rows = target(0xA3E9A3),target(0xA3E9BE)
    slots = {target(0xA3E991):0xA25610,keys+32:0xA27F10,rows+32:0xA28160}
    relocs = struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())
    check(sorted(r for r in relocs if r[0] in slots)==sorted((p,8,v) for p,v in slots.items()),
          "array release slots")
    for pc in (0xA27F10,0xA28160):
        skip = hex(pc+27)
        sequence(data,pc,"push rbx","mov rbx, rdi","mov rdi, qword ptr [rdi + 8]",
                 "lea rax, [rbx + 0x18]","cmp rdi, rax","je "+skip,
                 "test rdi, rdi","je "+skip,"call 0x801660",
                 "mov qword ptr [rbx + 8], 0","pop rbx","ret")
    # The parent destructor issues two independent delete[] calls. In
    # particular the first delete has no equality test against the other
    # vector, and nothing transfers ownership before the second delete.
    cleanup_order(data)
    sequence(data,0xA2573E,
             "lea rax, [rip + 0x3acbc43]","mov qword ptr [r14 + 0x30], rax",
             "mov dword ptr [r14 + 0x44], 0","mov rdi, qword ptr [r14 + 0x38]",
             "lea rax, [r14 + 0x48]","cmp rdi, rax","je 0xa25768","test rdi, rdi",
             "je 0xa25768","call 0x801660","mov qword ptr [r14 + 0x38], 0",
             "lea rax, [rip + 0x3acbc71]","mov qword ptr [r14 + 0x30], rax",
             "mov dword ptr [r14 + 0x44], 0","lea rax, [rip + 0x3acbbae]",
             "mov qword ptr [r14 + 8], rax","mov dword ptr [r14 + 0x1c], 0",
             "mov rdi, qword ptr [r14 + 0x10]","lea rax, [r14 + 0x20]","cmp rdi, rax",
             "je 0xa257ad","test rdi, rdi","je 0xa257ad","call 0x801660",
             "mov qword ptr [r14 + 0x10], 0")
    check(target(0xA2573E)==rows and target(0xA25783)==keys,"destructor table identity")
    # Half-open intervals. The fast scalar index is strictly below capacity.
    # The bulk path insists on n <= both capacities before accepting a group.
    inline = [[8+24,8+24+4*4],[48+24,48+24+4*16]]
    check(32<=inline[0][0]<inline[0][1]<=48 and 72<=inline[1][0]<inline[1][1]<=136,
          "inline storage crosses a header")
    return dict(inline=inline,delete_calls=["0xa25763","0xa257a8"],
                release_methods=[hex(slots[keys+32]),hex(slots[rows+32])])


def group(data):
    sequence(data,0xA2ADF6,"jmp 0x5910a00")
    sequence(data,0x5910A00,"xor r13d, r13d","cmp r12d, 4","jb 0x5910b9e",
             "cmp r15d, -1","jne 0x5910b9e","test ebx, ebx","jne 0x5910b9e",
             "cmp r12d, dword ptr [rbp + 0x18]","jg 0x5910b9e",
             "cmp r12d, dword ptr [rbp + 0x40]","jg 0x5910b9e",
             "mov ecx, dword ptr [rbp + 0x1c]","or ecx, dword ptr [rbp + 0x44]",
             "jne 0x5910b9e","mov rdi, qword ptr [r14 + 0x38]","mov r8, qword ptr [rbp + 0x10]",
             "mov r9, qword ptr [rbp + 0x38]","shl r12, 4","xor edx, edx",
             "lea rcx, [rdi + r12]","lea rsi, [r9 + r12]","cmp rcx, r9","jbe 0x5910a67",
             "cmp rsi, rdi","ja 0xa2ae0d","cmp rcx, r8","jbe 0x5910a7f",
             "mov rsi, r12","shr rsi, 2","add rsi, r8","cmp rsi, rdi","ja 0xa2ae0d","nop")
    sequence(data,0x5910A80,"movsxd rcx, dword ptr [rdi + r13 + 8]",
             "movsxd rsi, dword ptr [rdi + r13 + 0x18]","movsxd r10, dword ptr [rdi + r13 + 0x28]",
             "movsxd r11, dword ptr [rdi + r13 + 0x38]",
             *(f"imul {r}, {r}, 0xb0" for r in ("rcx","rsi","r10","r11")),
             *(op for r in ("rcx","rsi","r10","r11") for op in
               (f"cmp dword ptr [rax + {r} + 0x9c], 0","je 0xa2ae0d")),
             "movups xmm0, xmmword ptr [rdi + r13]","movups xmm1, xmmword ptr [rdi + r13 + 0x10]",
             "movups xmm2, xmmword ptr [rdi + r13 + 0x20]",
             "movups xmm3, xmmword ptr [rdi + r13 + 0x30]",
             "movaps xmm4, xmm0","movaps xmm5, xmm2","shufps xmm4, xmm1, 0xaa",
             "shufps xmm5, xmm3, 0xaa","shufps xmm4, xmm5, 0x88")
    sequence(data,0x5910B13,"movups xmmword ptr [r8 + rdx*4], xmm4","add edx, 4",
             "mov dword ptr [rbp + 0x1c], edx","movups xmmword ptr [r9 + r13], xmm0",
             "movups xmmword ptr [r9 + r13 + 0x10], xmm1","movups xmmword ptr [r9 + r13 + 0x20], xmm2",
             "movups xmmword ptr [r9 + r13 + 0x30], xmm3","mov dword ptr [rbp + 0x44], edx",
             "add r13, 0x40","cmp r13, r12","je 0xa2afa8","lea rcx, [r13 + 0x40]",
             "cmp rcx, r12","jbe 0x5910a80")


def overlap_control(original,product):
    """Synthetic invalid ownership. This deliberately cannot be deleted twice."""
    if __package__:
        from .blocks import B, END, HEAP, SP, Guest, q
    else:
        from blocks import B, END, HEAP, SP, Guest, q
    obj,src,table = END+0x1000,HEAP+0x100,HEAP+0x10000
    rows = b"".join(struct.pack("<QII",10+i,i,0) for i in range(1,5))
    def run(data,mask):
        g = Guest(data)
        g.enter = B+0xA2ADF6
        g.exits = [B+0xA2AFA8]
        g.uc.ctl_set_exits(g.exits)
        g.uc.mem_map(B+0x47C7000,4096,1)
        g.uc.mem_write(B+0x47C7538,q(table))
        g.uc.mem_write(SP+0x38,q(obj+48)+q(obj+8))
        for field in (16,56):
            g.uc.mem_write(obj+field,struct.pack("<QII",obj+256,8,0))
        g.uc.mem_write(src+56,q(END-len(rows)))
        g.uc.mem_write(END-len(rows),rows)
        for i in range(1,5):
            g.uc.mem_write(table+176*i+156,struct.pack("<I",1))
        g.run(dict(rsp=SP,rax=table,rbp=obj,r14=src,r12=4,r15=mask,rbx=0,rcx=100000))
        return bytes(g.uc.mem_read(obj+256,64))
    scalar_left,scalar_right = (run(data,1) for data in (original,product))
    left,right = (run(data,0xffffffff) for data in (original,product))
    check(scalar_left==scalar_right==left and left!=right,"missing ownership counterexample")
    pos = next(i for i,(a,b) in enumerate(zip(left,right,strict=True)) if a!=b)
    check((pos,left[pos],right[pos])==(4,2,0),"unexpected first difference")
    return dict(synthetic_invalid_ownership=True,scalar_equal=True,offset=pos,
                original=left[pos],grouped=right[pos])


def static_checks(original,product,*,ordered=False,v11=False):
    for data,patched in ((original,False),(product,True)):
        callers(data,patched,patched and v11)
    layout = ownership(original)
    check(layout==ownership(product),"inconsistent ownership")
    if v11:
        if __package__:
            from . import v11_filter
        else:
            import v11_filter
        guarded = v11_filter.instructions(original,product)
    elif ordered:
        if __package__:
            from . import ordered_copy
        else:
            import ordered_copy
        ordered_copy.instructions(original,product)
    else:
        group(product)
    return dict(images=[hashlib.sha256(b).hexdigest() for b in (original,product)],layout=layout,
                scope=dict(scalar="normal non-growing tail insertions, private stack and metadata",
                           grouped=("ordered scalar publication" if ordered else
                                    "valid inline storage or individually owned live arrays"),
                           same_object="equal lengths and matching keys at the unit merge loop",
                           excluded=["concurrent observations","faults","transient borrowed headers"]),
                same_object=same_object(original,product,precise=v11 in patcher.PRECISE_BUILDS),
                scalar=guarded["scalar"] if v11 else {mode:scalar(original,product,mode) for mode in SITES})


def verify(original,product):
    return dict(static_checks(original,product),negative_control=overlap_control(original,product))


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("v9",type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(),args.v9.read_bytes()),indent=2))
