"""Find the actual constructors that can supply the copy kernel.

Stack bounds use the native prologue AND the active unwind entry at each
CALL. They establish placement, not a points-to theorem about escaped
stack addresses. Entry paths must respect the ABI and instruction boundaries.
"""
from bisect import bisect_right

import struct
import sys
from pathlib import Path

from capstone import CS_AC_WRITE, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

if __package__:
    from . import flag_consumers as fc
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import flag_consumers as fc

require = fc.require
COPY,CTOR,ASSIGN,LINK = 0xA2ACB0,0xA3E980,0x2284F10,0xA2AFC0
ARRAY,OUTER = 0xD98780,0xD8F720
NODE = 0x44F14D0
WIDTH = 0xB8
SAVE = ("push rbp","push r15","push r14","push r13","push r12","push rbx")
RESTORE = ("pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
PRIVATE = ((0xF946D7,0xF94735,0xF9479C),(0xF94838,0xF94896,0xF948FC))


def take(data,pc,*expected):
    return fc.take(fc.dis,data,pc,*expected)


def writes(i):
    return {fc.register(i.reg_name(r)) for r in i.regs_access()[1]}


class Frames:
    def __init__(self,data,elf):
        self.data = data
        self.table = fc.unwind.index(elf)
        base,info = fc.unwind._info(elf)
        self.base,self.info = base,info
        self.cache = {}

    def get(self,pc):
        start,offset = self.table[bisect_right(self.table,(pc,1<<42))-1]
        if start not in self.cache:
            frame = self.info._parse_entry_at(offset-self.base)
            end = start+frame["address_range"]
            code = list(fc.dis.disasm(self.data[start:end],start))
            require(frame["initial_location"]==start and code and code[-1].address+code[-1].size==end,
                    "frame",hex(start))
            jumps = {i.operands[0].imm for i in code if i.group(CS_GRP_JUMP)
                     and i.operands[0].type==X86_OP_IMM}
            self.cache[start] = (frame,code,jumps)
        frame = self.cache[start][0]
        require(start<=pc<start+frame["address_range"],"outside active frame",hex(pc))
        return self.cache[start]

    def interval(self,start,stop):
        _,code,jumps = self.get(start)
        require(not any(start<x<stop for x in jumps),"interior transfer",hex(start))
        return [i for i in code if start<=i.address<stop]

    def location(self,pc,length):
        frame,code,jumps = self.get(pc)
        idx = next(j for j,i in enumerate(code) if i.address==pc)
        cfa = next(row["cfa"] for row in reversed(frame.get_decoded().table) if row["pc"]<=pc)
        # Follow copies of the destination address back to its LEA.
        reg = "rdi"
        for i in reversed(code[:idx]):
            require(i.address+i.size not in jumps and i.mnemonic!="call","alternate argument",hex(pc))
            if reg not in writes(i):
                continue
            dst,src = i.operands
            require(dst.type==X86_OP_REG and i.reg_name(dst.reg)==reg and dst.size==8,"lost arg")
            if i.mnemonic=="lea":
                m = src.mem
                require(src.type==X86_OP_MEM and not m.segment and not m.index,"complex stack")
                break
            require(i.mnemonic=="mov" and src.type==X86_OP_REG and src.size==8,"unknown argument")
            reg = i.reg_name(src.reg)
        else:
            raise ValueError("no frame location")
        base = i.reg_name(m.base)
        require(all(base not in writes(other) for other in code[:idx]
                    if other.address>i.address),"frame changed after address calculation",hex(pc))
        p = 0
        while code[p].mnemonic=="push" or (code[p].mnemonic,code[p].op_str)==("mov","rbp, rsp"):
            p += 1
        saved = sum(8 for op in code[:p] if op.mnemonic=="push")
        sub = code[p]
        require(sub.mnemonic=="sub" and sub.op_str.startswith("rsp, ")
                and sub.operands[1].type==X86_OP_IMM,"frame reservation")
        n = sub.operands[1].imm
        if base=="rsp":
            require((cfa.reg,cfa.offset)==(7,n+saved+8),"stack rule",hex(pc))
            lo = m.disp
        else:
            require(base=="rbp" and (cfa.reg,cfa.offset)==(6,16),"frame rule")
            take(self.data,code[0].address,"push rbp","mov rbp, rsp")
            lo = n+saved-8+m.disp
        require(0<=lo<lo+length<=n,"object crosses frame",hex(pc))
        return [hex(code[0].address),n,lo,lo+length]


def entries(elf,frames):
    direct = {k:[] for k in (COPY,CTOR,ASSIGN,LINK,ARRAY,OUTER,0x226CD00,0x236A650)}
    candidates = set(direct)|set(range(NODE-16,NODE+17,8))
    loaded = []
    for seg in elf.iter_segments():
        if seg["p_type"]!="PT_LOAD" or not seg["p_flags"]&1:
            continue
        for p,target,kind in fc.transfers(seg.data(),seg["p_vaddr"],candidates):
            if kind=="lea" and target==NODE:
                loaded.append(p-1)
                continue
            if kind=="0x7c" and p==0xA3E95A and target==CTOR:
                # Bytes inside LEA's ModRM and SIB would look like a short JL.
                require(any(i.address==0xA3E958 and i.address+i.size==0xA3E95D and
                            i.mnemonic=="lea" and i.op_str=="rdi, [rsp + 0x10]"
                            for i in frames.get(p)[1]),"embedded opcode")
                continue
            require(kind=="e8" and target in direct and any(i.address==p and i.mnemonic=="call"
                    and i.op_str==hex(target) for i in frames.get(p)[1]),"unresolved entry",hex(p))
            direct[target].append(p)
    for section in (".rela.dyn",".rela.plt"):
        require(not any(v in candidates for _,_,v in struct.iter_unpack(
                "<QQq",elf.get_section_by_name(section).data())),"related address relocation")
    require(not any(s["st_value"] in candidates for s in elf.get_section_by_name(".dynsym").iter_symbols()),
            "exported entry")
    require(loaded==[0xA27BD8] and direct[COPY]==[0xA27BFF,0xA3EA23,0x2284FDF]
            and direct[LINK]==[0xA27C18,0xA3EA52,0x2285002]
            and direct[ASSIGN]==[0x226CFE4,0x226CFF8,0x236A70D]
            and direct[ARRAY]==[0xD8FE2E,0xF94735,0xF94896] and direct[OUTER]==[0xD82213]
            and len(direct[CTOR])==61,"changed caller census")
    return direct


def outer_stack(data,frames):
    # The parent has a real stack reservation for the aggregate. Within
    # the checked prefix, all 27 fixed fields have independent placement.
    at = frames.location(0xD82213,0x1580)
    require(at==["0xd82010",0x1B78,0x330,0x18B0],"aggregate frame")
    frames.interval(0xD82208,0xD8225E)
    take(data,0xD82208,"lea rdi, [rsp + 0x330]","mov rsi, rbx","call 0xd8f720",
         "lea rdi, [rsp + 0x19e8]","mov rax, qword ptr [rsp + 0x10]",
         "lea rbx, [rax + 0x518]","lea rbp, [rax + 0x530]","mov rsi, rbx","mov rdx, rbp",
         "call 0x15827a0","lea rdi, [rsp + 0x1a60]","mov rsi, rbx","mov rdx, rbp",
         "call 0x13c1c40","lea rdi, [rsp + 0x330]","call 0xd90650")
    start = take(data,OUTER,*SAVE,"sub rsp, 0x108","mov r15, rsi","mov rbx, rdi")
    end = 0xD8FECD
    _,code,jumps = frames.get(OUTER)
    require(not any(OUTER<=t<start for t in jumps) and
            not any(writes(i)&{"rbx","r15"} for i in code if start<=i.address<end),"lost aggregate")
    frames.interval(0xD8FB1E,end)
    pc = take(data,0xD8FB1E,"lea r14, [rbx + 0x200]","lea rsi, [r15 + 0x200]",
              "mov rdi, r14","call 0xa3e980","lea rbp, [rip + 0x37b2aa5]","add rbp, 0x10",
              "mov qword ptr [rbx + 0x200], rbp")
    offsets = [0x200+i*WIDTH+(24 if i>=22 else 0) for i in range(27)]
    sites = [0xD8FB2F]
    for j,off in enumerate(offsets[1:],1):
        if j==22:
            pc = take(data,pc,"lea rdi, [rbx + 0x11d0]","lea rax, [rip + 0x37aa760]",
                      "mov qword ptr [rbx + 0x11d0], rax","xorps xmm0, xmm0",
                      "movups xmmword ptr [rbx + 0x11d8], xmm0","mov rdx, qword ptr [r15 + 0x11d8]",
                      "mov ecx, dword ptr [r15 + 0x11e4]","mov qword ptr [rsp + 0x28], rdi",
                      "xor esi, esi","call 0xd98780")
        n = 0xD8-8*j-(8 if j>=22 else 0)
        spill = "[rsp]" if not n else f"[rsp + {n:#x}]" if n>9 else "[rsp + 8]"
        pc = take(data,pc,f"lea rdi, [rbx + {off:#x}]",f"lea rsi, [r15 + {off:#x}]",
                  f"mov qword ptr {spill}, rdi")
        if j==1:
            pc = take(data,pc,"mov qword ptr [rsp + 0xd8], r14")
        sites.append(pc)
        pc = take(data,pc,"call 0xa3e980",f"mov qword ptr [rbx + {off:#x}], rbp")
    require(pc==end and offsets[-1]+WIDTH==0x1580,"aggregate bounds")
    # Check the corresponding reverse drop sequence and intermediate array.
    _,code,jumps = frames.get(0xD90650)
    p = take(data,0xD90650,*SAVE,"push rax","mov r13, rdi")
    require(not any("r13" in writes(i) for i in code if p<=i.address<0xD908F8),"release receiver")
    count = 0
    p = 0xD90754
    for off in reversed(offsets):
        if off==0x1118:
            p = take(data,p,"lea r14, [r13 + 0x11d0]","lea rax, [rip + 0x37a9dca]",
                     "mov qword ptr [r13 + 0x11d0], rax","mov ecx, dword ptr [r13 + 0x11e4]",
                     "test ecx, ecx","jle 0xd907df","imul rbx, rcx, 0xb8","xor ebp, ebp",
                     "nop dword ptr [rax]","mov rdi, qword ptr [r13 + 0x11d8]",
                     "mov rax, qword ptr [rdi + rbp]","add rdi, rbp","call qword ptr [rax]",
                     "add rbp, 0xb8","cmp rbx, rbp","jne 0xd907c0","mov rax, qword ptr [r14]",
                     "mov dword ptr [r13 + 0x11e4], 0","mov rdi, r14","call qword ptr [rax + 0x20]")
        p = take(data,p,f"lea rdi, [r13 + {off:#x}]","call 0xea1bc0")
        count += 1
    require(p==0xD908F8 and {x for x in jumps if 0xD90754<x<p}=={0xD907C0,0xD907DF},"drop order")
    return dict(frame=at,calls=[hex(x) for x in sites],offsets=offsets,reverse_drops=count)


def constructed_arrays(data,frames):
    # Together with outer_stack these are ALL callers of the insertion
    # routine. In each case the array has just been initialized empty.
    for first,call,drop in PRIVATE:
        frames.interval(first,call+5)
        p = take(data,first,"lea rdi, [rsp + 0x28]","mov rsi, rax","call 0xa3e980")
        p = take(data,p,f"lea rbx, [rip + {0x45425E0-p-7:#x}]","add rbx, 0x10",
                 "mov qword ptr [rsp + 0x28], rbx","lea rdi, [rsp + 0xe0]",
                 "add r14, 0xf8","mov rsi, r14","call 0xa3e980","mov qword ptr [rsp + 0xe0], rbx")
        require(take(data,p,f"lea rbx, [rip + {0x453A568-p-7:#x}]","mov qword ptr [rsp], rbx",
                     "xorps xmm0, xmm0","movups xmmword ptr [rsp + 8], xmm0","mov rdi, rsp",
                     "lea rdx, [rsp + 0x28]","xor esi, esi","mov ecx, 2","call 0xd98780")
                ==call+5,"wrong vector source")
        take(data,drop,"lea rdi, [rsp + 0xe0]","call 0xea1bc0",
             "lea rdi, [rsp + 0x28]","call 0xea1bc0")
    # n==0 takes the reserve-free branch and skips the body. n>0
    # forces allocation (old length, position and capacity all zero).
    p = take(data,ARRAY,*SAVE,"sub rsp, 0x38","mov ebx, ecx","mov rbp, rdx","mov r14d, esi",
             "mov ecx, dword ptr [rdi + 0x10]","mov eax, dword ptr [rdi + 0x14]",
             "lea edx, [rax + rbx]","cmp edx, ecx","jle 0xd988dc","mov qword ptr [rsp + 0x10], rdi",
             "cvtsi2ss xmm0, ecx","mulss xmm0, dword ptr [rip + 0x2a9184c]",
             "cvttss2si eax, xmm0","cmp edx, eax","cmovl edx, eax","mov qword ptr [rsp + 8], rdx",
             "imul rdi, rdx, 0xb8","call 0x802200","movsxd rcx, ebx",
             "mov qword ptr [rsp + 0x20], rcx","movsxd rcx, r14d","imul rcx, rcx, 0xb8",
             "mov qword ptr [rsp + 0x30], rax","mov qword ptr [rsp + 0x28], rcx",
             "add rax, rcx","mov qword ptr [rsp], rax","mov qword ptr [rsp + 0x18], rbx",
             "test ebx, ebx","je 0xd9884b","imul r14, qword ptr [rsp + 0x20], 0xb8",
             "lea r15, [rip + 0x37a9dd2]","add r15, 0x10","mov rbx, qword ptr [rsp]",
             "nop word ptr cs:[rax + rax]")
    require(p==0xD98820 and struct.unpack_from("<f",data,0xD987B8+0x2A9184C)[0]==1.5,"array growth")
    p = take(data,p,"lea r12, [rbx + 0xb8]","lea r13, [rbp + 0xb8]","mov rdi, rbx","mov rsi, rbp",
             "call 0xa3e980","mov qword ptr [rbx], r15","mov rbx, r12","mov rbp, r13",
             "add r14, -0xb8","jne 0xd98820")
    # The three move ranges are empty. Publication is later than the
    # constructor loop, including any nested virtual callbacks in it.
    p = take(data,p,"mov rbp, qword ptr [rsp + 0x10]","mov rsi, qword ptr [rbp + 8]",
             "mov rbx, qword ptr [rsp + 0x28]","lea rdx, [rsi + rbx]","mov rdi, rbp",
             "mov r14, qword ptr [rsp + 0x30]","mov rcx, r14","call 0xd98a50",
             "mov rax, qword ptr [rbp + 8]","add rbx, rax","movsxd rcx, dword ptr [rbp + 0x14]",
             "imul rdx, rcx, 0xb8","add rdx, rax","imul rax, qword ptr [rsp + 0x20], 0xb8",
             "mov rcx, qword ptr [rsp]","add rcx, rax","mov rdi, rbp","mov rsi, rbx","call 0xd98a50",
             "mov rbx, qword ptr [rsp + 0x18]","add ebx, dword ptr [rbp + 0x14]",
             "mov dword ptr [rbp + 0x14], 0","mov rdx, qword ptr [rbp + 8]","mov rdi, rbp",
             "mov rsi, rdx","mov rcx, r14","call 0xd98a50","mov rax, qword ptr [rbp]",
             "mov rdi, rbp","call qword ptr [rax + 0x20]","mov qword ptr [rbp + 8], r14",
             "mov rax, qword ptr [rsp + 8]","mov dword ptr [rbp + 0x10], eax",
             "mov dword ptr [rbp + 0x14], ebx","jmp 0xd98a36")
    require(p==0xD988DC,"insertion join")
    take(data,p,"movsxd rcx, eax","mov r15, qword ptr [rdi + 8]","test ebx, ebx",
         "mov dword ptr [rsp], r14d","je 0xd98966")
    take(data,0xD98966,"mov dword ptr [rdi + 0x14], edx","test ebx, ebx","je 0xd98a36")
    take(data,0xD98A36,"add rsp, 0x38",*RESTORE)
    take(data,0xD98A50,*SAVE,"sub rsp, 0x18","cmp rsi, rdx","je 0xd98b82")
    take(data,0xD98B82,"add rsp, 0x18",*RESTORE)
    take(data,0xD98760,"push rbx","mov rbx, rdi","mov rdi, qword ptr [rdi + 8]",
         "test rdi, rdi","je 0xd9877a","call 0x801660","mov qword ptr [rbx + 8], 0",
         "pop rbx","ret")
    return dict(array=hex(ARRAY),allocation="0xd987cd",construct="0xd98834",stride=WIDTH,
                inactive="0xd98934",publish=["0xd988c8","0xd988d1","0xd988d4"])


def assignment(data,frames):
    # Two fields in one enclosing object and a third in the larger
    # assignment. The latter still calls ASSIGN on exact self-assignment.
    take(data,0x226CD00,"push rbp","mov rbp, rsp",*SAVE[1:],"sub rsp, 0x108",
         "mov qword ptr [rbp - 0xc0], rcx","mov r13, rdx","mov qword ptr [rbp - 0xb8], rsi",
         "mov qword ptr [rbp - 0xc8], rdi")
    take(data,0x226CE7A,"mov r14, qword ptr [rbp - 0xc8]")
    take(data,0x226CEA8,"mov r12, qword ptr [rbp - 0xc0]")
    take(data,0x226CFDB,"lea rdi, [r14 + 0x30]","lea rsi, [r12 + 8]","call 0x2284f10",
         "lea rdi, [r14 + 0xe8]","lea rsi, [r12 + 0xc0]","call 0x2284f10")
    _,code,jumps = frames.get(0x226CD00)
    require(not any(0x226CD00<=x<0x226CD2C or 0x226CE7A<x<=0x226CEA8 or
                    0x226CFDB<x<0x226CFFD for x in jumps),"assignment bypass")
    for i in code:
        if i.address>=0x226CFFD:
            break
        require(not (i.address>0x226CE7A and "r14" in writes(i) or
                     i.address>0x226CEA8 and "r12" in writes(i)),"lost assignment receiver")
        for op in i.operands:
            if op.type==X86_OP_MEM and op.access&CS_AC_WRITE and i.reg_name(op.mem.base)=="rbp":
                require(i.address in (0x226CD14,0x226CD25) or op.mem.disp>=-0xB8 or
                        op.mem.disp+op.size<=-0xC8,"clobbered receiver")
    for start,pc,dst,src in ((0xA3E0D0,0xA3E197,"r15","rbp"),(0x236A650,0x236A70D,"r14","r12")):
        first = take(data,start,*SAVE,"push rax",f"mov {src}, rsi",f"mov {dst}, rdi")
        _,code,jumps = frames.get(pc)
        require(not any(start<=x<first for x in jumps) and
                not any(writes(i)&{src,dst} for i in code if first<=i.address<=pc),"aggregate pair")
    take(data,0xA3E186,"lea r14, [r15 + 0x3a0]","lea rsi, [rbp + 0x3a0]",
         "mov rdi, r14","call 0xa3e980","lea rax, [rip + 0x3b0443d]",
         "add rax, 0x10","mov qword ptr [r15 + 0x3a0], rax")
    take(data,0x236A661,"cmp rdi, rsi","je 0x236a698")
    take(data,0x236A6FE,"lea rdi, [r14 + 0x3a0]","lea rsi, [r12 + 0x3a0]","call 0x2284f10",
         "movups xmm0, xmmword ptr [r12 + 0x458]","movups xmmword ptr [r14 + 0x458], xmm0")
    frames.interval(0xA3E186,0xA3E19C)
    seq = frames.interval(0x236A698,0x236A712)
    require(not any(i.group(CS_GRP_JUMP) or i.mnemonic=="call" for i in seq[:-1]),"self edge")
    return {"0x226cfe4":[0x30,8],"0x226cff8":[0xE8,0xC0],"0x236a70d":[0x3A0,0x3A0]}


def census(data,elf):
    frames = Frames(data,elf)
    direct = entries(elf,frames)
    outer = outer_stack(data,frames)
    nonlocal_calls = {0xA3E197,0x1130DE7,0x123A834,0x1596A2E}
    take(data,0x1130DD0,*SAVE,"sub rsp, 0x128","mov rbx, rdx","mov rbp, rdi","call 0xa3e980")
    take(data,0x123A820,"push r14","push rbx","sub rsp, 0x28","mov rbx, rsi","mov r14, rdi",
         "add rsi, 0x2c0","call 0xa3e980")
    take(data,0x1596891,"mov r14, rsi","mov rbp, rdi")
    take(data,0x1596A1D,"lea rbx, [rbp + 0x90]","lea rsi, [r14 + 0x90]","mov rdi, rbx","call 0xa3e980")
    seq = frames.get(0x1596A2E)[1]
    require(not any("rbp" in writes(i) for i in seq if 0x1596897<=i.address<0x1596A2E),"lost base")
    other = nonlocal_calls | {0xD98834,0xD98934} | {int(x,16) for x in outer["calls"]}
    require(other<=set(direct[CTOR]),"missing constructors")
    local = {hex(p):frames.location(p,WIDTH) for p in direct[CTOR] if p not in other}
    require(len(local)==28,"stack call count")
    return dict(stack=local,aggregate=outer,container=constructed_arrays(data,frames),
                arguments=list(map(hex,sorted(nonlocal_calls))),assignment=assignment(data,frames),
                entries={hex(a):list(map(hex,calls)) for a,calls in direct.items() if a!=CTOR})
