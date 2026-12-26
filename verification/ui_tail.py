"""Track the residual high RAX through the map-icon button tail.

Normal initialization and updates, typed array contents, live objects,
private frames and ABI calls. The lookup need not succeed. Even the log
and null-button path leads to the same implementation on normal return.
"""
import io
import json
from pathlib import Path
import struct
import sys

from capstone import CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

if __package__:
    from . import postcall as p
    from .flag_consumers import dis, transfers, unwind
    from .root_flow import require, take
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import postcall as p
    from flag_consumers import dis, transfers, unwind
    from root_flow import require, take


BUTTON = 0x47A40B0
HIDE = 0x35BE160
# RTTI, primary address point, class name, base descriptor offset
BUTTONS = {
    BUTTON:(0x47A3770,"15CButtonStandard",0),
    0x45F8120:(0x45F7C40,"13CEffectButton",24),
    0x47A40C8:(0x47A3C18,"23CCallbackButtonStandard",16),
    0x47AA388:(0x47A9EF0,"18CMultiSpriteButton",16),
    0x47AED00:(0x47AA3B0,"19CNullButtonStandard",24),
}


def bindings(data,elf):
    ro, = (s for s in elf.iter_segments() if s["p_type"]=="PT_GNU_RELRO")
    lo,hi = ro["p_vaddr"],ro["p_vaddr"]+ro["p_memsz"]
    bias = lo-ro["p_offset"]
    rel = {q:t for q,k,t in struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data()) if k==8}
    def word(q):
        require(lo<=q<=hi-8,"outside RELRO",hex(q))
        return struct.unpack_from("<q",data,q-bias)[0]
    def link(q):
        require(q in rel and word(q)==rel[q],"relative binding",hex(q))
        return rel[q]
    def table(ptr,name,off=None,target=None):
        t = link(ptr-8)
        require(word(ptr-16)==0 and ptr-16 not in rel and
                data.startswith(name.encode()+b"\0",link(t+8)),"primary type",name)
        if off is not None:
            require(link(ptr+off)==target,"slot target",name)
        return t
    table(0x469E4F0,"22CGalacticObjectMapIcon",32,0x270F360)
    table(0x47A89B8,"4CGui",96,0x360CF70)
    table(0x47A46B0,"16CContainerWindow",224,0x35CECD0)
    table(0x47AC1A8,"20CNullContainerWindow",224,0x3625A20)
    table(0x47A4D78,"9CPdxArrayIP15CButtonStandardiE")
    table(0x44E9A58,"9CPdxArrayI7CStringiE")
    # Every relative reference to the family is either an enumerated
    # class-base relation or a table header, including secondary tables.
    bases = {t+off for t,(_,_,off) in BUTTONS.items() if off}
    for t,(ptr,name,off) in BUTTONS.items():
        require(table(ptr,name,128,HIDE)==t,"button type")
        if off:
            require(link(t+off)==BUTTON and (off==16 or word(t+32)==2),"primary base",name)
    offsets = {t:[] for t in BUTTONS}
    for q,t in rel.items():
        if t in offsets and q not in bases:
            offsets[t].append(word(q-8))
    for t,values in offsets.items():
        require(values.count(0)==1 and all(x<=0 for x in values) and len(values) in (3,4),
                "unexpected RTTI reference",hex(t))
    require(0x2711CA0 not in rel.values(),"address-taken helper")


def saved(data,elf):
    # For each reaching path retain only the checked definitions of saved
    # registers. This also tests jumps around a producer and partial writes.
    index = dict(unwind.index(elf))
    addr,info = unwind._info(elf)
    routes = {
        0x27074E0:({"rbx":0x27074F1},0x2707BFB),
        0x26D6700:({"rbx":0x26D6748},0x26D67E0),
        0x2708FB0:({"r15":0x2708FC0,"r13":0x270917C},0x270983D),
        0x35C5B80:({"rbx":0x35C5B9E},0x35C675D),
        0x35D70C0:({"r12":0x35D70E9},0x35D721D),
        0x360F8B0:({"r14":0x360F8B8},0x360FA1F),
        0x3624040:({"rbx":0x362405C},0x3624246),
        0x270F360:({"r15":0x270F369},0x270F488),
        0x2711CA0:({"rbx":0x2711CA7},0x2711D45),
    }
    for start,(defs,sink) in routes.items():
        f = info._parse_entry_at(index[start]-addr)
        code = {i.address:i for i in dis.disasm(data[start:start+f["address_range"]],start)}
        work,seen = [(start,frozenset())],set()
        while work:
            q,known = state = work.pop()
            if state in seen:
                continue
            seen.add(state)
            if q==sink:
                require(known==defs.keys(),"unbound saved pointer",hex(q))
                continue
            i = code[q]
            for reg in i.regs_access()[1]:
                name = p.register(i.reg_name(reg))
                if name in defs:
                    known = known|{name} if q==defs[name] else known-{name}
            if i.group(CS_GRP_JUMP):
                if i.operands[0].type==X86_OP_IMM:
                    work.append((i.operands[0].imm,known))
                else:
                    require(q in (0x2711D5A,0x2711DBC),"unknown computed transfer",hex(q))
            if i.mnemonic!="jmp" and not i.group(CS_GRP_RET) and q+i.size in code:
                work.append((q+i.size,known))
        require((sink,frozenset(defs)) in seen,"unreachable producer",hex(sink))


def sources(data):
    def at(pc,*ops):
        return take(dis,data,pc,*ops)
    # Map icon constructor and both routes to the window factory.
    require(data.startswith(b"star_mapicon\0",0x27074FB+0x12A185C) and
            data.startswith(b"has_intel_hostile\0",0x2709848+0x123EBB2),"lookup keys")
    at(0x27074F1,"mov rbx, rdi","lea rsi, [rip + 0x12a185c]","lea r15, [rsp + 8]",
       "mov rdi, r15","call 0x34b0220","mov rdi, rbx","mov rsi, r15","mov rdx, r14","call 0x26d6700")
    at(0x2707538,"lea rax, [rip + 0x1f96fb1]","mov qword ptr [rbx], rax")
    at(0x26D6748,"mov rbx, rdi","lea r14, [rdi + 0x20]")
    at(0x26D67E0,"mov rdi, rbx","call 0x26d6850")
    at(0x26D6850,"push rbx","mov rbx, rdi","lea rax, [rip + 0x23f86bd]","cmp qword ptr [rax], 0",
       "je 0x26d687b","lea rax, [rip + 0x2f2a1a0]","mov rdi, qword ptr [rax]","lea rsi, [rbx + 0x20]",
       "mov rax, qword ptr [rdi]","xor edx, edx","xor ecx, ecx","call qword ptr [rax + 0x60]",
       "jmp 0x26d689a","lea rax, [rip + 0x23f868e]","mov rdi, qword ptr [rax]","xor esi, esi",
       "call 0xd79520","lea rsi, [rbx + 0x20]","mov rdi, rax","xor edx, edx","call 0x257f7a0",
       "mov qword ptr [rbx + 8], rax")
    at(0x257F7A0,"mov rcx, qword ptr [rdi]","mov rax, qword ptr [rdi + 8]","mov rdi, qword ptr [rax + 0xf0]",
       "mov rax, qword ptr [rdi]","mov rax, qword ptr [rax + 0x60]","jmp rax")
    at(0x2707BFB,"mov rdi, rbx","call 0x2708fb0")
    at(0x2708FC0,"mov r15, rdi")
    at(0x270917C,"lea r13, [r15 + 8]")
    at(0x270983D,"mov rbx, qword ptr [r13]","lea rsi, [rip + 0x123ebb2]","lea r14, [rsp + 8]",
       "mov rdi, r14","call 0x34b0220","mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r14",
       "call qword ptr [rax + 0xe0]","mov qword ptr [r15 + 0xa30], rax")

    # The CGui factory builds a container or returns its null container.
    at(0x360CF87,"mov r14, rdi","call 0x360d0c0","test rax, rax","je 0x360cfd7",
       "cmp dword ptr [rax + 0x148], 0x264","jne 0x360cfd7","mov rsi, qword ptr [r14 + 0x108]",
       "mov rdi, rax","mov rdx, r14","mov rcx, r12","mov r8, r15","call 0x35e0ee0",
       "mov rbx, rax","lea rsi, [rax + 0x38]","test rax, rax","cmove rsi, rax",
       "mov rax, qword ptr [r14]","mov rdi, r14","call qword ptr [rax + 0xa8]","jmp 0x360d088")
    at(0x360D081,"mov rbx, qword ptr [r14 + 0x2c0]","mov rax, rbx","add rsp, 0x198",
       "pop rbx","pop r12","pop r14","pop r15","ret")
    at(0x35E0EF1,"mov r12, rdx","mov r13, rsi","mov rbp, rdi","mov edi, 0xc10","call 0x801f30",
       "mov rbx, rax","mov qword ptr [rsp], r15","mov rdi, rax","mov rsi, rbp","mov rdx, r13",
       "mov rcx, r12","mov r8, rbp","mov r9, r14","call 0x35c5b80","mov rax, rbx")
    at(0x35C5B9E,"mov rbx, rdi","mov qword ptr [rsp + 0x80], rcx","mov rdx, rcx","call 0x3667d80",
       "lea rax, [rip + 0x11deaf8]","mov qword ptr [rbx], rax")
    at(0x35C5F0F,"lea rax, [rip + 0x11dee62]","mov qword ptr [rbx + 0x660], rax",
       "movups xmmword ptr [rbx + 0x668], xmm0","lea rax, [rip + 0xf23b2d]",
       "mov qword ptr [rbx + 0x678], rax","movups xmmword ptr [rbx + 0x680], xmm0")
    at(0x35C675D,"mov rax, qword ptr [rsp + 0x80]","mov qword ptr [rbx + 0xb10], rax")
    at(0x3667DBE,"add rdi, 0x38","call 0x3617430")
    at(0x361746E,"mov qword ptr [rdi + 0x40], rdx")


def fallbacks(data):
    def at(pc,*ops):
        return take(dis,data,pc,*ops)
    # Each cache hit and its allocation path load/store the same global.
    at(0x360F8B8,"mov r14, rdi")
    at(0x360F957,"mov r15, qword ptr [rip + 0x1ff10b2]","test r15, r15","je 0x360fac5",
       "mov qword ptr [r14 + 0x278], r15")
    at(0x360FAC5,"mov r12, qword ptr [r14 + 0x108]","mov edi, 0x300","call 0x801f30",
       "mov r15, rax","mov rdi, rax","mov rsi, r12","mov rdx, r14","mov rcx, rbx","call 0x3624040",
       "mov qword ptr [rip + 0x1ff0f1f], r15","mov qword ptr [r14 + 0x278], r15")
    at(0x362405C,"mov rbx, rdi")
    at(0x3624152,"mov rdi, rbx","mov rsi, r12","mov rdx, r15","mov rcx, r14","xor r9d, r9d","call 0x35bc200")
    at(0x35BC22A,"mov r13, rdi","mov r15, qword ptr [rsp + 0xf0]","mov qword ptr [rsp + 8], rcx",
       "mov rdx, rcx","call 0x35b7120","lea rax, [rip + 0x11e7527]","mov qword ptr [r13], rax")
    at(0x3624246,"lea rax, [rip + 0x1186163]","mov qword ptr [rbx], rax")
    at(0x360FA0F,"mov r15, qword ptr [rip + 0x1ff106a]","test r15, r15","je 0x360fd0e",
       "mov qword ptr [r14 + 0x2c0], r15")
    at(0x360FD15,"mov r12, qword ptr [r14 + 0x270]","mov edi, 0xc18","call 0x801f30",
       "mov r15, rax","mov rdi, rax","mov rsi, rbx","mov rdx, r14","mov rcx, r12","call 0x36258f0",
       "mov qword ptr [rip + 0x1ff0d3f], r15","mov qword ptr [r14 + 0x2c0], r15")
    at(0x36258FD,"mov r14, rcx","mov r15, rdx","mov r12, rsi","mov rbx, rdi",
       "mov edi, 0x6c8","call 0x801f30","mov r13, rax","mov rdi, rax","mov rsi, r12",
       "mov rdx, r15","call 0x35dddb0","mov qword ptr [rsp], 0","mov rdi, rbx","xor esi, esi",
       "mov rdx, r12","mov rcx, r15","mov r8, r13","mov r9, r14","call 0x35c5b80",
       "lea rax, [rip + 0x118685f]","mov qword ptr [rbx], rax")
    at(0x3625A20,"mov rax, qword ptr [rdi + 0x78]","mov rax, qword ptr [rax + 0x278]","ret")


def lookup(data):
    # No assumption about comparison outcomes. Loop invariant i in
    # [0,count), R15 = 16 + 48*i. Success reads pointers[i], a null
    # result or exhaustion selects the cached null button on normal return.
    take(dis,data,0x35CECD0,"jmp 0x35d70c0")
    take(dis,data,0x35D70CE,"mov r14, rsi","mov rbx, rdi","lea rsi, [rdi + 0x678]",
         "lea rdx, [rdi + 0x660]","mov rax, qword ptr [rdi + 0xb10]",
         "mov r12, qword ptr [rax + 0x278]","mov rdi, r14","call 0x35d6110",
         "test rax, rax","jne 0x35d7220")
    take(dis,data,0x35D721D,"mov rax, r12","add rsp, 0x198","pop rbx","pop r12","pop r14","pop r15","ret")
    take(dis,data,0x35D6121,"mov r15, rdx","mov r12, rsi","mov r14, rdi","call 0x34b2420",
         "mov dword ptr [rbp - 0x2c], eax","movsxd rcx, eax","mov r13, rsp",
         "lea rax, [rcx + 0xf]","and rax, 0xfffffffffffffff0","sub r13, rax","mov rsp, r13",
         "mov rsi, qword ptr [r14 + 0x10]","mov r14, rcx","mov rdi, r13","mov rdx, r14",
         "call 0x801470","test r14d, r14d","je 0x35d617c","xor ebx, ebx","nop",
         "movsx edi, byte ptr [r13 + rbx]","test edi, edi","je 0x35d617c","call 0x802610",
         "mov byte ptr [r13 + rbx], al","add ebx, 1","cmp rbx, r14","jb 0x35d6160",
         "mov eax, dword ptr [r12 + 0x14]","mov qword ptr [rbp - 0x48], rax",
         "test eax, eax","jle 0x35d61ed","mov qword ptr [rbp - 0x40], r14",
         "mov r14, r12","mov qword ptr [rbp - 0x38], r15","mov r15d, 0x10",
         "xor r12d, r12d","jmp 0x35d61ae","nop","add r12, 1","add r15, 0x30",
         "cmp qword ptr [rbp - 0x48], r12","je 0x35d61ed","mov rbx, r14",
         "mov rax, qword ptr [r14 + 8]","lea rdi, [rax + r15]","add rdi, -0x10",
         "call 0x34b2420","cmp dword ptr [rbp - 0x2c], eax","jne 0x35d61a0",
         "mov rax, qword ptr [rbx + 8]","mov rsi, qword ptr [rax + r15]","mov rdi, r13",
         "mov rdx, qword ptr [rbp - 0x40]","call 0x801fd0","test eax, eax","jne 0x35d61a0",
         "mov rax, qword ptr [rbp - 0x38]","mov rax, qword ptr [rax + 8]",
         "mov rax, qword ptr [rax + r12*8]","jmp 0x35d61ef","xor eax, eax","lea rsp, [rbp - 0x28]",
         "pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")


def returned_width(data):
    """Every ordinary return overwrites EAX and clears bits 32..63."""
    start,end = 0xB5F590,0xB5F7B7
    c = {i.address:i for i in dis.disasm(data[start:end],start)}
    require(max(c)+c[max(c)].size==end,"partial producer")
    take(dis,data,0xB5F6A4,"call 0xb37380","mov r14d, eax")
    take(dis,data,0xB5F77A,"mov eax, r14d","add rsp, 0x2e0","pop rbx","pop r12",
         "pop r14","pop r15","pop rbp","ret")
    require({i.address for i in c.values() if i.group(CS_GRP_RET)}=={0xB5F78C},
            "unverified return")
    for i in c.values():
        if i.group(CS_GRP_JUMP):
            t = i.operands[0]
            require(t.type==X86_OP_IMM and t.imm in c and not 0xB5F77A<t.imm<=0xB5F78C,
                    "bypassed return write",hex(i.address))


def residual(data):
    returned_width(data)
    take(dis,data,0x270F369,"mov r15, rdi")
    take(dis,data,0x270F488,"mov rdi, r15","mov rsi, r14","call 0x2711ca0",
         "mov rax, qword ptr [rip + 0x2598256]")
    take(dis,data,0x2711CA0,"push r14","push rbx","push rax","mov r14, rsi","mov rbx, rdi")
    take(dis,data,0x2711D3C,"call 0xb5f590","test al, al","je 0x2711d5c",
         "mov rdi, qword ptr [rbx + 0xa30]","mov rcx, qword ptr [rdi]","sub rcx, -0x80",
         "add rsp, 8","pop rbx","pop r14","jmp qword ptr [rcx]")
    # On the no-op edge RAX survives but has no consumer. On the
    # remaining edge it is overwritten before even the first callback.
    take(dis,data,HIDE,"push rbx","cmp byte ptr [rdi + 9], 0","je 0x35be19f","mov rbx, rdi",
         "mov byte ptr [rdi + 9], 0","mov rdi, qword ptr [rdi + 0x190]",
         "mov rax, qword ptr [rdi]","call qword ptr [rax + 0x78]",
         "mov rdi, qword ptr [rbx + 0x1b0]","test rdi, rdi","je 0x35be18d",
         "mov rax, qword ptr [rdi]","call qword ptr [rax + 0x78]",
         "mov rdi, qword ptr [rbx + 0x1c0]","test rdi, rdi","je 0x35be19f",
         "pop rbx","jmp 0x3658f60","pop rbx","ret")
    reached,calls,_,_ = p.walk(lambda q:next(dis.disasm(data[q:q+15],q)),[(HIDE,p.units("rax"))],"callee")
    require(not calls and {q for q in reached if data[q]==0xc3}=={0x35BE1A0},"forwarding before overwrite")


def analyze(data):
    elf = ELFFile(io.BytesIO(data))
    bindings(data,elf)
    saved(data,elf)
    sources(data)
    fallbacks(data)
    lookup(data)
    residual(data)
    entries = {e for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and s["p_flags"]&1
               for e in transfers(s.data(),s["p_vaddr"],{0x2711CA0})}
    require(entries=={(0x270F48E,0x2711CA0,"e8")},"other direct caller",entries)


def verify(stock,product):
    for image in (stock,product):
        analyze(image)
    return dict(window="star_mapicon",key="has_intel_hostile",field="0xa30",
                container_lookup="0x35d70c0",names="0x678",buttons="0x660",
                null_window="GUI+0x2c0",null_button="GUI+0x278",
                primary_tables={hex(q):name for q,name,_ in BUTTONS.values()},
                tail="0x2711d5a",slot="0x80",target=hex(HIDE),direct_caller="0x270f48e",
                producer="0xb5f590",zero_extend="0xb5f77a",possible_upper_bits=[8,31],
                hidden="RAX survives until the unconditional overwrite at 0x270f493.",
                visible="Clear byte +9, load child +0x190, overwrite RAX at 0x35be175 before the first callback.",
                scope="Both ELFs. Only an incoming RAX difference. Ordinary ABI calls, initialized CGui, "
                      "completed constructors, aligned typed arrays with corresponding entries, stable "
                      "live objects and private frames. Other factories, indirect entry, exceptions and concurrent replacement excluded.")


if __name__=="__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
