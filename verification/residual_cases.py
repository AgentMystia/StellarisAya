"""Rarity's negative filter and the profile sample in logical trigger dispatch.

Only the first match in the registry can produce a success. If its identity
is absent from the owner's rows, the ordinary getter returns true or false,
but membership is false either way. Replacing it with the null getter is
safe ONLY for the enclosing loop, and only if those calls have no effects.

Use the executable's Itanium RTTI graph and installation paths as independent
evidence. A type descriptor names every direct base by pointer. A shortest
path from any further derived type would need a further incoming base
reference to one of the two descriptors. Count ALL relative references,
including secondary vtable headers. Require the only non-header reference
to be the single-inheritance edge. This argument assumes local complete
RTTI with standard RELA pointers and live complete objects. It does not
prove all registry writers, or absence of forged or external classes.
"""
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone import CS_AC_WRITE, CS_GRP_JUMP
from capstone.x86_const import (X86_OP_IMM, X86_OP_MEM, X86_OP_REG,
                                X86_REG_RBX, X86_REG_RIP, X86_REG_RSP)
from elftools.elf.elffile import ELFFile

if __package__:
    from . import flag_consumers as fc, ordered_flow, trigger_flow
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import flag_consumers as fc, ordered_flow, trigger_flow

require = fc.require
BASE, NULL = 0x4561D30, 0x44F3368
VT, NV = 0x4561AF0, 0x44F3270
INSERT = 0x118EF80
NORETURN = {0x801890:"_Unwind_Resume",0x801C90:"__cxa_throw"}
SITES = (0x118E405,0x118E49C,0x118F7FF,0x118FA5C)
CTORS = ((0x118B260,0x118B6D4,0x118B2A6,0x118B5B6),
         (0x118B8A0,0x118BD8B,0x118B8E7,0x118BBED),
         (0x118BD90,0x118C1FB,0x118BDD0,0x118C0DA))


def take(data,pc,*ops):
    return fc.take(fc.dis,data,pc,*ops)


def incoming(refs):
    for t,vt,extra in ((BASE,VT,{NULL+16}),(NULL,NV,set())):
        observed = {p for p,v in refs.items() if v==t}
        require(observed=={vt-8,vt+0x38-8}|extra,"unexplained RTTI reference",hex(t))
    require(refs.get(VT+16)==0x118E730 and refs.get(NV+16)==0xA34FE0,"validity target")


def hierarchy(data,elf):
    syms = elf.get_section_by_name(".dynsym")
    refs,symbolic = {},{}
    require(elf.get_section_by_name(".relr.dyn") is None,"packed relocs")
    require(not any(s["st_value"] in (BASE,NULL,VT,NV,INSERT,0x1076110)
                    for s in syms.iter_symbols()),"exported entry")
    for name in (".rela.dyn",".rela.plt"):
        for p,k,v in struct.iter_unpack("<QQq",elf.get_section_by_name(name).data()):
            require(p not in refs and p not in symbolic,"ambiguous relocation")
            if k==8:
                refs[p] = v
            else:
                symbolic[p] = (k&0xffffffff,syms.get_symbol(k>>32).name,v)
            require(v not in (INSERT,VT,NV,0x1076110),"extra code or table pointer")
    incoming(refs)
    relro, = (s for s in elf.iter_segments() if s["p_type"]=="PT_GNU_RELRO")
    for t,vt,kind,name in ((BASE,VT,"21__vmi","15CStaticModifier"),
                           (NULL,NV,"20__si","14TPdxNullObjectI15CStaticModifierE")):
        require(relro["p_vaddr"]<=vt-16<t+24<=relro["p_vaddr"]+relro["p_filesz"],
                "outside RELRO")
        require(symbolic[t]==(1,"_ZTVN10__cxxabiv1"+kind+"_class_type_infoE",16)
                and data.startswith(name.encode()+b"\0",refs[t+8]),"RTTI kind or name")
        for addr,offset in ((vt-16,0),(vt+0x38-16,-120)):
            file = addr-relro["p_vaddr"]+relro["p_offset"]
            require(struct.unpack_from("<q",data,file)[0]==offset and
                    addr not in refs and addr not in symbolic,"wrong subobject")
    for pc,name in ((0x802A60,"calloc"),(0x802200,"_Znam"),(0x801EB0,"memcpy"),
                    (0x8002B0,"memset"),(0x800570,"__cxa_guard_acquire"),
                    (0x802940,"__cxa_guard_release"),*NORETURN.items()):
        i = fc.code_at(data,pc)
        require(i.mnemonic=="jmp" and i.operands[0].type==X86_OP_MEM and
                i.operands[0].mem.base==X86_REG_RIP and
                symbolic[pc+i.size+i.disp]==(6 if name=="calloc" else 7,name,0),
                "import",name)
    edges = {p:[] for p in (INSERT,VT,NV,0x1076110)}
    for seg in elf.iter_segments():
        if seg["p_type"]=="PT_LOAD" and seg["p_flags"]&1:
            for pc,target,op in fc.transfers(seg.data(),seg["p_vaddr"],edges):
                require(op==("lea" if target in (VT,NV) else "e8"),"unexpected edge")
                edges[target].append(pc-1 if op=="lea" else pc)
    require(edges[INSERT]==list(SITES) and edges[NV]==[0xA085E5,0xA34EA7] and
            edges[VT]==[c[3] for c in CTORS]+[0x118E667,0x118E74B],"extra references")
    return [hex(p) for p in edges[0x1076110]]


def dominates(code,expected):
    """Every normal entry-to-target path must have visited each required PC."""
    table = {i.address:i for i in code}
    work = [(code[0].address,frozenset())]
    required = set().union(*expected.values())
    seen,hit = set(),set()
    while work:
        pc,passed = work.pop()
        if (pc,passed) in seen:
            continue
        seen.add((pc,passed))
        if pc in required:
            passed = passed|{pc}
        if pc in expected:
            require(expected[pc]<=passed,"bypass",hex(pc))
            hit.add(pc)
        require(pc in table,"unresolved normal path",hex(pc))
        i = table[pc]
        if i.group(CS_GRP_JUMP):
            work.append((i.operands[0].imm,passed))
        if i.mnemonic=="call" and i.operands[0].type==X86_OP_IMM and i.operands[0].imm in NORETURN:
            continue
        if i.mnemonic not in ("jmp","ret","ud2"):
            work.append((pc+i.size,passed))
    require(hit==set(expected),"missing normal path")


def install(data,pc,vt):
    return take(data,pc,f"lea rax, [rip + {vt-pc-7:#x}]","mov qword ptr [rbx], rax",
                f"lea rax, [rip + {vt+0x38-pc-17:#x}]","mov qword ptr [rbx + 0x78], rax")


def constructors(data):
    for lo,hi,bind,pc in CTORS:
        code,targets = fc.routine(data,lo,hi)
        take(data,bind,"mov rbx, rdi")
        end = install(data,pc,VT)
        require(not any(lo<x<=bind or pc<x<end for x in targets),"interior entry")
        exit_pc, = (i.address for i in code if i.mnemonic=="ret")
        require(end<exit_pc,"unexpected constructor layout")
        for i in code:
            writes = {fc.register(i.reg_name(r)) for r in i.regs_access()[1]}
            if i.address<bind:
                require("rdi" not in writes and i.mnemonic!="call","lost this")
            if "rbx" in writes:
                require(i.address in (bind,exit_pc-10),"lost receiver")
            if end<=i.address<exit_pc:
                for op in i.operands:
                    if op.type==X86_OP_MEM and op.access&CS_AC_WRITE and op.mem.base==X86_REG_RBX:
                        require(not op.mem.index and op.mem.disp>=0x80,"replaced vptr")
        take(data,exit_pc-10,"pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")
        dominates(code,{exit_pc:{bind,pc}})
    # The global loaded on a lookup miss is the same storage overwritten
    # here after the base constructor and before the ready-byte store.
    end = take(data,0xA08590,"push rbx","cmp qword ptr [rip + 0x40ba9d7], 0","je 0xa08612",
               "cmp byte ptr [rip + 0x40ba9de], 0","jne 0xa08612",
               "mov rdi, qword ptr [rip + 0x40ba9cd]","mov esi, 2","call 0x34aa680",
               "mov rbx, qword ptr [rip + 0x40ba9b4]","mov edx, 0x230","mov rdi, rbx",
               "xor esi, esi","call 0x8002b0","lea rcx, [rip + 0x4b1308e]",
               "mov rdi, rbx","mov esi, 0xffffffff","mov rdx, rcx","xor r8d, r8d","call 0x118b260")
    take(data,install(data,end,NV),"mov rdi, qword ptr [rip + 0x40ba977]","mov esi, 1",
         "call 0x34aa680","mov byte ptr [rip + 0x40ba96e], 1","pop rbx","ret")
    require(0xA085BC+0x40BA9B4==0x1076247+0x3A4CD29==0x4AC2F70,"null global")


def registrations(data):
    # Each receiver owns the array at +0x38. The two alternate parsing
    # branches may call a secondary method before publishing the new object.
    save = ("push rbp","push r15","push r14","push r13","push r12","push rbx")
    take(data,0x118E230,*save,"sub rsp, 0x68","mov r15d, edx","mov r12, rsi",
         "mov qword ptr [rsp + 0x10], rdi","lea rax, [rdi + 0x38]",
         "mov qword ptr [rsp + 0x20], rax")
    take(data,0x118F5B0,*save,"sub rsp, 0x168","mov r14, rsi",
         "mov r12, rdi","cmp dword ptr [rdi + 0x68], 1","movzx eax, cl",
         "mov dword ptr [rsp + 8], eax","movzx eax, dl","mov dword ptr [rsp + 0xc], eax",
         "mov qword ptr [rsp + 0x18], rsi","mov qword ptr [rsp + 0x10], rdi","jne 0x118f865",
         "lea rax, [r12 + 0x38]","mov qword ptr [rsp + 0x20], rax")
    take(data,0x118F865,"lea rbx, [rsp + 0x68]","lea rax, [r12 + 0x38]",
         "mov qword ptr [rsp + 0x20], rax")
    alloc = ("mov edi, 1","mov esi, 0x230","call 0x802a60")
    array = "mov rdi, qword ptr [rsp + 0x20]"
    for start,saved,arg in ((0x118E3CB,"rbx","rbp"),(0x118E462,"rbp","r14")):
        take(data,start,*alloc,f"mov {saved}, rax","mov rdi, rax","lea rsi, [rsp + 0x28]",
             f"mov rdx, {arg}","mov ecx, dword ptr [rsp + 0xc]","call 0x118bd90",
             f"mov qword ptr [rsp], {saved}","mov rax, qword ptr [rsp + 0x10]",
             "mov esi, dword ptr [rax + 0x4c]",array,"mov rdx, rsp","call 0x118ef80")
    for start,index,arg,join in ((0x118F79D,"r13d","r15",0x118F7EB),(0x118F9FA,"r15d","r13",0x118FA48)):
        take(data,start,"mov r12, qword ptr [rsp + 0x10]",f"lea {arg}, [rsp + 0x48]",
             "mov rbx, rax",*alloc,"mov rbp, rax","mov rdi, rax",f"mov esi, {index}",
             f"mov rdx, {arg}","mov rcx, rbx","mov r8d, dword ptr [rsp + 8]","call 0x118b260",
             "cmp dword ptr [r12 + 0x68], 1",f"je {join:#x}","mov rdi, rbp","add rdi, 0x78",
             "mov rax, qword ptr [rbp + 0x78]","mov rsi, r14","call qword ptr [rax + 0x20]",
             "mov qword ptr [rsp + 0x30], rbp","mov esi, dword ptr [r12 + 0x4c]",
             array,"lea rdx, [rsp + 0x30]","call 0x118ef80")
    for lo,hi,expected,slots in (
        (0x118E230,0x118E52D,{SITES[0]:{0x118E24D,0x118E3CB},SITES[1]:{0x118E24D,0x118E462}},
         {0x118E244,0x118E24D}),
        (0x118F5B0,0x118FB2B,{SITES[2]:{0x118F5EE,0x118F79D},SITES[3]:{0x118F86F,0x118F9FA}},
         {0x118F5DE,0x118F5EE,0x118F86F})):
        code,targets = fc.routine(data,lo,hi)
        dominates(code,expected)
        require(not any(lo<=x<=min(slots)+8 for x in targets),"frame entry")
        for site,pcs in expected.items():
            require(not any(max(pcs)<x<=site and x not in (0x118F7EB,0x118FA48)
                            for x in targets),"jump into publication")
        for i in code:
            if i.group(CS_GRP_JUMP) and i.operands[0].imm in (0x118F865,0x118F7EB,0x118FA48):
                require(i.address in (0x118F5E3,0x118F7D8,0x118FA35),"skipped constructor")
            if min(slots)<i.address<max(expected) and i.mnemonic!="call":
                require(X86_REG_RSP not in i.regs_access()[1],"unstable frame")
            for op in i.operands:
                if op.type==X86_OP_MEM and op.access&CS_AC_WRITE and op.mem.base==X86_REG_RSP:
                    if any(op.mem.disp<x+8 and x<op.mem.disp+op.size for x in (16,32)):
                        require(i.address in slots,"registry slot clobber",hex(i.address))


def insertion(data):
    # RDI = owner+0x38, ESI = n at +0x4c, RDX points to one private
    # pointer. For n == index the two addresses compared on the ordinary
    # path coincide. On growth the second memcpy has a zero byte count.
    end = take(data,INSERT,"push rbp","push r15","push r14","push r13","push r12","push rbx",
               "sub rsp, 0x18","mov ebp, esi","mov r14, rdi",
               "movsxd r15, dword ptr [rdi + 0x14]","cmp r15d, dword ptr [rdi + 0x10]",
               "jne 0x118f04a","lea eax, [r15 + 1]","mov dword ptr [rsp + 0xc], eax",
               "cvtsi2ss xmm0, r15d","mulss xmm0, dword ptr [rip + 0x269b04e]",
               "cvttss2si ebx, xmm0","cmp eax, ebx","cmovge ebx, eax","lea rdi, [rbx*8]",
               "mov qword ptr [rsp + 0x10], rdx","call 0x802200","mov r13, rax",
               "movsxd r12, ebp","mov rax, qword ptr [rsp + 0x10]","mov rax, qword ptr [rax]",
               "mov qword ptr [r13 + r12*8], rax","mov rbp, qword ptr [r14 + 8]",
               "lea rdx, [r12*8]","mov rdi, r13","mov rsi, rbp","call 0x801eb0",
               "lea rsi, [r12*8]","add rsi, rbp","lea rdx, [r15*8]","add rdx, rbp",
               "lea rdi, [r12*8 + 8]","add rdi, r13","sub rdx, rsi","call 0x801eb0",
               "mov dword ptr [r14 + 0x14], 0","mov rax, qword ptr [r14]","mov rdi, r14",
               "call qword ptr [rax + 0x20]","mov qword ptr [r14 + 8], r13",
               "mov dword ptr [r14 + 0x10], ebx","mov eax, dword ptr [rsp + 0xc]",
               "mov dword ptr [r14 + 0x14], eax","jmp 0x118f111")
    require(end==0x118F04A,"growth exit")
    take(data,end,"mov rax, qword ptr [r14 + 8]","mov rcx, qword ptr [rdx]",
         "mov qword ptr [rax + r15*8], rcx","lea eax, [r15 + 1]",
         "mov dword ptr [r14 + 0x14], eax","mov rcx, qword ptr [r14 + 8]",
         "movsxd r12, ebp","lea r8, [rcx + r12*8]","lea rdx, [rcx + r15*8]",
         "cmp r8, rdx","je 0x118f111")
    take(data,0x118F111,"shl r12, 3","add r12, qword ptr [r14 + 8]","mov rax, r12",
         "add rsp, 0x18","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")


def entry(data):
    # The owner is saved before the guard. Both the warm and initializing
    # paths join at 0x1076131, even when acquire reports another initializer.
    end = take(data,0x1076110,"push rbp","push r15","push r14","push r13","push r12",
               "push rbx","sub rsp, 0x68","mov qword ptr [rsp + 0x18], rdi",
               "mov al, byte ptr [rip + 0x3a7336f]","test al, al","je 0x10762d3",
               "movsxd rax, dword ptr [rip + 0x3a73354]","mov cl, 4","test rax, rax",
               "je 0x10762c2","mov rcx, qword ptr [rip + 0x3a73336]","add rax, rcx")
    require(end==0x107614D,"owner adjustment")
    take(data,0x107615C,"nop dword ptr [rax]")
    take(data,0x10762D3,"lea rdi, [rip + 0x3a731be]","call 0x800570","test eax, eax",
         "je 0x1076131","mov dword ptr [rsp + 0x20], 0x3020100","lea rdi, [rip + 0x3a73182]",
         "lea rsi, [rsp + 0x20]","mov edx, 4","call 0x1077c20",
         "lea rdi, [rip + 0x1994]","lea rsi, [rip + 0x3a73165]",
         "lea rdx, [rip + 0x375120e]","call 0x8006e0","lea rdi, [rip + 0x3a73172]",
         "call 0x802940","jmp 0x1076131")


def private_prefix(data,start,end):
    """All operations from entering the wrapper to obtaining the flag address."""
    code,_ = fc.routine(data,start,end)
    depth = 0
    for i in code:
        ops = i.operands
        if i.mnemonic=="push" and ops[0].type==X86_OP_REG and ops[0].size==8:
            depth += 8
        elif (i.mnemonic=="sub" and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_RSP
              and ops[1].type==X86_OP_IMM and ops[1].imm==8):
            depth += 8
        elif i.mnemonic=="mov" and ops[1].type in (X86_OP_REG,X86_OP_IMM):
            dest = ops[0]
            if dest.type==X86_OP_REG:
                require(fc.register(i.reg_name(dest.reg))!="rsp","stack replacement")
            else:
                m = dest.mem
                require(dest.type==X86_OP_MEM and m.base==X86_REG_RSP and not m.index
                        and not m.segment and 0<=m.disp<=depth-dest.size,"nonprivate write")
        else:
            raise ValueError("observable wrapper prefix",hex(i.address))
    return depth


def profile(stock,product):
    """Only the enabled-byte access can see asynchronous profile toggles.

    Project out reads, private stacks and delays. All other shared state
    involved in dispatch stays stable. For a hit, let the original read
    coincide with the early read. For fallback, discard the early read
    and use the later native one, if the virtual entry actually samples.
    Conversely, insert the early read immediately before the original's
    private setup with no intervening toggle up to its ordinary sample.
    A hit then implies a zero sample, exactly the suppressed branch.
    """
    trigger_flow.verify_profiler(fc.dis,stock,product)
    trigger_flow.verify_returns(fc.dis,stock)
    trigger_flow.verify_returns(fc.dis,product)
    take(stock,0x124AE87,"mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r15",
         "call qword ptr [rax + 0x10]")
    take(stock,0x2D753DA,"mov rax, qword ptr [rdi + 0x78]","mov rdi, qword ptr [rax]",
         "mov rax, qword ptr [rdi]","call qword ptr [rax + 0x10]")
    take(stock,0x2D75408,"mov rax, qword ptr [r12 + 0x78]","mov rdi, qword ptr [rax + rbx*8]",
         "mov rax, qword ptr [rdi]","mov rsi, r14","call qword ptr [rax + 0x10]")
    take(stock,0x1248F7F,"xor r15d, r15d","mov rax, qword ptr [rbx]","mov rdi, rbx",
         "mov rsi, r14","call qword ptr [rax + 0xc0]","test al, al","je 0x1248faa",
         "mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r14","call qword ptr [rax + 0x20]")
    for start,end in ((0x124AE8D,0x124AE93),(0x2D753E1,0x2D753E7),(0x2D75411,0x2D7541A),
                      (0x1248F88,0x1248FA1)):
        require(stock[start:end]==product[start:end],"different call suffix",hex(start))
    for data in stock,product:
        require(private_prefix(data,0x1248F30,0x1248F46)==40,"wrapper stack depth")
        take(data,0x1248F30,"push r15","push r14","push r12","push rbx","push rax",
             "mov r14, rsi","mov rbx, rdi","mov qword ptr [rsp], 0","lea rax, [rip + 0x42d2373]")
        # The selected +0x78 getter returns zero. This path skips all
        # scope loads and cannot read the flag again before dispatch.
        take(data,0x1249A50,"push rbp","push r15","push r14","push r12","push rbx",
             "sub rsp, 0x70","mov r14, rsi","mov rbx, rdi","mov rax, qword ptr [rdi]",
             "call qword ptr [rax + 0x78]","mov r15, rax","mov rdi, r14","mov rsi, rax",
             "call 0x1038ee0","mov bpl, 1","test al, al","jne 0x1249b8d")
        take(data,0x1038EE0,"push rbx","mov bl, 1","test rsi, rsi","je 0x1038efa")
        take(data,0x1038EFA,"mov eax, ebx","pop rbx","ret")
        take(data,0x1249B8D,"mov eax, ebp","add rsp, 0x70","pop rbx","pop r12",
             "pop r14","pop r15","pop rbp","ret")
    guards = {}
    for site,count in ((0x124AE87,2),(0x2D753DA,3),(0x2D75408,3)):
        pc = fc.code_at(product,site).operands[0].imm
        for _ in range(count):
            pc += fc.code_at(product,pc).size
        guards[hex(site)] = hex(pc)
    return dict(wrapper="0x1248f30",sample="0x1248f4d",flag="0x551b2c0",early=guards,
                tables=122,body_targets=85,
                projection="Toggle writes and callbacks are visible. Reads are pure, private "
                           "steps can stutter. Stable object and dispatch slots, ordinary RAM, "
                           "adequate stack, existing trigger body and unwind contracts. Does "
                           "not fix the timing or compare exact read traces.",
                forward="Pair a hit with a zero native sample at the early guard. On fallback "
                        "drop that read and pair the actual native calls, even if the flag "
                        "changed between the two reads.",
                reverse="Place the extra read and private setup adjacent to the native sample. "
                        "Leave unknown methods on the original route.")


def verify(stock,product):
    images = []
    methods = []
    for data in (stock,product):
        elf = ELFFile(io.BytesIO(data))
        if data is stock:
            ordered_flow.verify(fc.dis,stock,product,elf)
        entry(data)
        constructors(data)
        registrations(data)
        insertion(data)
        methods.append(trigger_flow.methods(data,elf))
        images.append((hashlib.sha256(data).hexdigest(),hierarchy(data,elf)))
    require(methods[0]==methods[1],"different trigger methods")
    require(images[0][1]==images[1][1],"different rarity callers")
    return dict(images=[row[0] for row in images],profile=profile(stock,product),
                rarity_calls=images[0][1],
                typeinfo={"CStaticModifier":hex(BASE),"TPdxNullObject<CStaticModifier>":hex(NULL)},
                primary_slots={hex(VT+16):"0x118e730",hex(NV+16):"0xa34fe0"},
                secondary_this_offset=120,constructors=[hex(c[0]) for c in CTORS],
                null_constructor="0xa08590",null_global="0x4ac2f70",
                insert_calls=list(map(hex,SITES)),insert=hex(INSERT),
                validity="Effective disabled byte in year_proofs.ordered_consumer is the raw "
                         "byte for ordinary objects and 1 for a null object, even if a registry "
                         "row itself points to that object. The null getter always returns 0.",
                result="Local RTTI closure gives two pure validity targets. In the enclosing "
                       "loop, a negative filter preserves the complete result and cleanup. "
                       "The first successful key overwrites the private dword by zero extension. "
                       "On exhaustion RCX comes from the common iterator before CL becomes 4.",
                premises=[
                    "Complete local Itanium RTTI using ordinary RELA pointers. Registry entries "
                    "are live primary CStaticModifier objects and the null singleton is initialized.",
                    "Valid stable storage and lengths, private frames, normal ABI returns, "
                    "common inputs and paired outcomes of shared calls, "
                    "standard pure bcmp, no faults, observers of scratch state or racing changes.",
                    "Registration evidence covers direct calls to this insert helper. Allocation "
                    "succeeds, n+1 fits signed int32, callbacks preserve object types and private "
                    "storage, and release preserves new storage. Other registry writers and "
                    "construction, destruction, unwinding and dynamic extensions remain open."])


if __name__=="__main__":
    print(json.dumps(verify(*(Path(x).read_bytes() for x in sys.argv[1:])),indent=2))
