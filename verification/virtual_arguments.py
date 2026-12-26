"""Bind ten postcall signatures to concrete tables and their effects.

The quantifier is over the reported bindings, not over possible runtime
objects. Valid vptrs, ABI-conforming allocation, common memory inputs and
equal external outcomes are premises. Recursive calls and unwind are separate.
"""
from collections import Counter
from functools import lru_cache
import io
import struct

from elftools.elf.elffile import ELFFile

from . import postcall as live
from .retain_flow import take


check = live.check
BASE = 0x44F1498
NAME = {0xA2B0EB:8,0xA37E7D:8,0xA2B14E:0,0xA37EEA:0,0xA37F58:0,0xE9D7CD:0}
MOD = {0xA2B110:88,0xA37EA1:88,0xA37F16:88,0xE9D77A:96}
PAIRS = {0xA27AB0:0xA27C30,0xA35020:0xA35030,0xA2B1C0:0xA2B1D0}


def bindings(image):
    elf = ELFFile(io.BytesIO(image))
    dyn = elf.get_section_by_name(".dynsym")
    seg, = (s for s in elf.iter_segments() if s["p_type"]=="PT_GNU_RELRO")
    lo,hi = seg["p_vaddr"],seg["p_vaddr"]+seg["p_memsz"]
    bias = lo-seg["p_offset"]
    rel,sym = {},{}
    for section in (".rela.dyn",".rela.plt"):
        for p,k,t in struct.iter_unpack("<QQq",elf.get_section_by_name(section).data()):
            check(p not in rel and p not in sym,"duplicate relocation",p)
            if k==8:
                rel[p] = t
            elif k&0xffffffff in (1,7):
                sym[p] = (k&0xffffffff,dyn.get_symbol(k>>32).name,t)
    for pc,name in ((0x8000F0,"_ZdlPvSt11align_val_t"),(0x800400,"_ZdlPv"),
                    (0x800910,"_ZnwmSt11align_val_t")):
        i = next(live.dis.disasm(image[pc:pc+15],pc))
        check(i.mnemonic=="jmp" and i.op_str.startswith("qword ptr [rip + ") and
              sym.get(pc+i.size+i.disp)==(7,name,0),"allocator binding",pc)
    check(sym[BASE]==(1,"_ZTVN10__cxxabiv117__class_type_infoE",16) and
          image.startswith(b"24CPdxModifierNameImplBase\0",rel[BASE+8]),"base RTTI",BASE)
    types = {p-16 for p,v in rel.items() if v==BASE}
    for t in types:
        check(sym.get(t)==(1,"_ZTVN10__cxxabiv120__si_class_type_infoE",16),"direct base",t)
    names = {p+8 for p,t in rel.items() if t in types}
    check(len(names)==len(types)==34 and {rel[p-8] for p in names}==types,"name tables",BASE)
    mods = {p-88 for p,t in rel.items() if t in PAIRS}
    check(Counter(rel[p+88] for p in mods)=={0xA27AB0:19,0xA35020:3,0xA2B1C0:1},
          "modifier tables",BASE)
    for p in mods|names:
        off = 0 if p in names else 88
        top = -120 if p in (0x44F32A8,0x4561B28) else 0
        check(lo<=p-16 and p+off+16<=hi and struct.unpack_from("<q",image,p-bias-16)[0]==top
              and p-16 not in rel and p-16 not in sym,"RELRO table offset-to-top",p)
        for q in (p-8,p+off,p+off+8):
            check(q in rel and struct.unpack_from("<Q",image,q-bias)[0]==rel[q],"slot",q)
        if p in mods:
            check(rel[p+96]==PAIRS[rel[p+88]],"release binding",p)
    return {p:(rel[p],rel[p+8]) for p in sorted(names)}, {p:rel[p+88] for p in sorted(mods)}


def name_body(image,p,clone):
    if image[p]==0xc3:
        take(image,clone,"mov rax, rdi","ret")
        return "identity"
    take(image,clone,"mov rax, rdi","lock add dword ptr [rdi + 8], 1","ret")
    if image[p]==0xf0:
        take(image,p,"lock sub dword ptr [rdi + 8], 1",f"jne {p+17:#x}",
             "mov esi, 0x40","jmp 0x8000f0","ret")
        return "counted"
    # A heap string also needs a non-owning allocator check before delete.
    off = image[p+14]
    check(off in (32,40,48,88),"string layout",p)
    take(image,p,"push rbx","lock sub dword ptr [rdi + 8], 1",f"jne {p+55:#x}",
         "mov rbx, rdi",f"mov rsi, qword ptr [rdi + {off:#x}]",
         f"lea rax, [rdi + {off+16:#x}]","cmp rsi, rax",f"je {p+41:#x}",
         f"lea rdi, [rbx + {off-16:#x}]",f"mov rdx, qword ptr [rbx + {off+16:#x}]",
         "add rdx, 1","call 0x34a1470","mov esi, 0x40","mov rdi, rbx",
         "pop rbx","jmp 0x8000f0","pop rbx","ret")
    return f"counted_string_{off:#x}"


def modifier_bodies(image):
    take(image,0xA35020,"mov rax, rdi","ret")
    for p in (0xA35030,0xA27C30):
        take(image,p,"ret")
    take(image,0xA2B1C0,"mov rax, rdi","lock add dword ptr [rdi + 0xb4], 1","ret")
    take(image,0xA2B1D0,"lock sub dword ptr [rdi + 0xb4], 1","jne 0xa2b1f7",
         "mov eax, 0xb8","add rax, qword ptr [rsi + 8]","cmp qword ptr [rsi], 0",
         "cmove rax, rsi","mov qword ptr [rax], rdi","mov qword ptr [rsi + 8], rdi",
         "jmp 0xe9d740","ret")
    # Pop from the primary or fallback free list. The third path allocates.
    take(image,0xA27AB0,"push r15","push r14","push rbx","mov r14, rsi","mov r15, rdi",
         "mov rbx, qword ptr [rsi]","test rbx, rbx","je 0xa27adc",
         "mov rax, qword ptr [rbx + 0xb8]","mov qword ptr [r14], rax",
         "test rax, rax","jne 0xa27b04","mov qword ptr [r14 + 8], 0","jmp 0xa27b04",
         "mov rax, qword ptr [r14 + 0x10]","test rax, rax","je 0xa27b1e",
         "mov rbx, qword ptr [rax]","test rbx, rbx","je 0xa27b1e",
         "mov rcx, qword ptr [rbx + 0xb8]","mov qword ptr [rax], rcx","test rcx, rcx",
         "jne 0xa27b04","mov qword ptr [rax + 8], 0","mov dword ptr [rbx + 0xb4], 1",
         "mov qword ptr [rbx + 0xb8], 0","jmp 0xa27bec","mov edi, 0xc0","mov esi, 0x40",
         "call 0x800910","mov rbx, rax","xorps xmm0, xmm0",
         *(f"movaps xmmword ptr [rax{f' + {n:#x}' if n else ''}], xmm0"
           for n in (16,0,64,48,128,160,176,32,80,96,112,144)),
         "lea rax, [rax + 0x20]","mov qword ptr [rbx + 0x18], 4",
         "lea rcx, [rip + 0x3ac97b7]","mov qword ptr [rbx + 8], rcx",
         "mov qword ptr [rbx + 0x10], rax","mov qword ptr [rbx + 0x40], 4",
         "lea rax, [rip + 0x3ac97f0]","mov qword ptr [rbx + 0x30], rax",
         "lea rax, [rbx + 0x48]","mov qword ptr [rbx + 0x38], rax",
         "lea rax, [rip + 0x3ac9875]","mov qword ptr [rbx + 0x88], rax",
         "lea rax, [rip + 0x3d9fa37]","mov qword ptr [rbx + 0xa0], rax",
         "movabs rax, 0xffffffff00000001","mov qword ptr [rbx + 0xa8], rax",
         "mov byte ptr [rbx + 0xb0], 1","lea rax, [rip + 0x3ac98f1]",
         "mov qword ptr [rbx], rax","mov dword ptr [rbx + 0xb4], 1",
         "mov edx, 0x186a0","mov rdi, rbx","mov rsi, r15","mov ecx, 0xffffffff",
         "xor r8d, r8d","call 0xa2acb0","lea rdi, [rbx + 0x88]","add r15, 0x88",
         "mov rsi, r15","mov rdx, r14","call 0xa2afc0","mov rax, rbx",
         "pop rbx","pop r14","pop r15","ret")


def analyze(image):
    names,mods = bindings(image)
    effects = Counter(name_body(image,*pair) for pair in names.values())
    take(image,0x34A1470,"cmp dword ptr [rdi], 1","jne 0x34a1476","ret",
         "mov rdi, rsi","jmp 0x800400")
    modifier_bodies(image)
    @lru_cache(None)
    def decode(pc):
        return next(live.dis.disasm(image[pc:pc+15],pc))
    _,calls,_,_ = live.walk(decode,live.seeds(live.patch.SITES),"arbitrary")
    points = {}
    for pc,off in (NAME|MOD).items():
        args = "rdi" if pc in NAME else "rdi rsi"
        result = "rax" if off in (8,88) else None
        check(pc in calls and not calls[pc]&live.expand(args) and
              live.VIRTUAL[pc]==(off,len(args.split())) and live.RESULT.get(pc)==result,
              "call contract",pc)
        if pc in NAME:
            take(image,pc-3,"mov rax, qword ptr [rdi]")
        points[hex(pc)] = [off,args,result]
    take(image,0xA2B105,"mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, qword ptr [rsp + 0x28]")
    take(image,0xA37E98,"mov rax, qword ptr [rbx]","mov rdi, rbx","mov rsi, r14")
    take(image,0xA37EEE,"mov rsi, r14","lea r14, [rip + 0x3d8f6f8]",
         "mov qword ptr [rsp + 0x18], r14","mov rax, qword ptr [rsp + 0x30]",
         "mov qword ptr [rsp + 0x28], rax","mov dword ptr [rsp + 0x24], ebp",
         "mov byte ptr [rsp + 0x17], 0","mov rax, qword ptr [rbx]","mov rdi, rbx")
    take(image,0xE9D777,"mov rsi, r15")
    load = ("mov rdi, qword ptr [r12 + rbx]","mov rax, qword ptr [rdi]")
    if decode(0xE9D770).mnemonic=="jmp":
        take(image,0xE9D770,"jmp 0x5910c20")
        take(image,0x5910C20,"lea rsi, [rip - 0x4edbbf7]","lea rax, [rbx + 0x200]",
             "cmp rax, r13","jae 0x5910c3a","mov rax, qword ptr [r12 + rax]",
             "prefetcht0 byte ptr [rax]",*load,"cmp qword ptr [rax + 0x60], rsi",
             "jne 0xe9d777")
    else:
        take(image,0xE9D770,*load)
    # A concrete producer of a counted vptr, before either copy helper.
    init = decode(0xA27BD8)
    table = init.address+init.size+init.disp
    check(mods.get(table)==0xA2B1C0,"new object dispatch",table)
    # Start each native copy helper with all other volatile units arbitrary.
    nested = {}
    for pc,args in ((0xA2ACB0,"rdi rsi rdx rcx r8"),(0xA2AFC0,"rdi rsi rdx")):
        _,out,_,_ = live.walk(decode,[(pc,live.VOLATILE-live.expand(args))],"callee")
        nested[hex(pc)] = dict(inputs=args,outbound_calls=len(out))
    return dict(dispatch=points,name_effects=dict(effects),allocated_vptr=hex(table),
                name_tables={hex(p):list(map(hex,pair)) for p,pair in names.items()},
                secondary_tables={"0x44f32a8":-120,"0x4561b28":-120},
                modifier_tables={hex(p):[hex(t),hex(PAIRS[t])] for p,t in mods.items()},
                native_helper_reads_before_nested_forwarding=nested)


def verify(original,v9):
    result = analyze(original)
    check(analyze(v9)==result,"different bindings or contracts",BASE)
    return dict(**result,scope="Both ELF files. Direct single-inheritance name types and listed modifier slot pairs only.",
                effects=["Name +8 identity or atomic increment. +0 RET or atomic decrement and on zero optional string delete then aligned delete.",
                         "Modifier +88 identity, atomic increment, or pool pop/allocation then native copies.",
                         "Modifier +96 RET or atomic decrement and on zero pool append then tail to 0xe9d740."],
                remaining="Dynamic membership, equal memory at reads, ABI allocators, nested forwarding, recursive effects, unwind and interleavings.")
