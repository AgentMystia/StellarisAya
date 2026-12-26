"""Data flow after ordinary calls, starting from every rewritten continuation.

First keep every incoming difference across CALL. Then allow *every* volatile
register to differ on return except for the specified result bits. Both
analyses merge by union at every instruction and converge on loops. Check
possible argument differences in the first layer of direct callees as well.
Nested forwarding, non-variadic signatures, stack arguments, memory effects
and exceptions remain separate contracts.
"""
from collections import Counter
from functools import lru_cache
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if __package__:
    from patcher import build as patch
    from .contracts import CALLER, PER_SITE, SCRATCH, VECTORS, access, expand, register, units
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"patcher"))
    import build as patch
    from contracts import CALLER, PER_SITE, SCRATCH, VECTORS, access, expand, register, units


dis = Cs(CS_ARCH_X86,CS_MODE_64)
dis.detail = True
VOLATILE = expand(CALLER)|{"flags"}
SAVED = expand("rbx rbp r12 r13 r14 r15")
ARGS = expand("rdi rsi rdx rcx r8 r9 "+VECTORS)
NORETURN = {0x800460:"_ZSt20__throw_length_errorPKc",0x801890:"_Unwind_Resume",
            0x801E70:"_ZSt19__throw_logic_errorPKc",0x801C90:"__cxa_throw"}
IMPORTS = {0x800400:"_ZdlPv",0x800570:"__cxa_guard_acquire",0x801660:"_ZdaPv",
           0x801EB0:"memcpy",0x801F30:"_Znwm",0x8023E0:"bcmp",0x802940:"__cxa_guard_release",**NORETURN}
# Integer argument count, including this, indexed by the actual dispatch.
VIRTUAL = {
    **{pc:(0,1) for pc in (0xA2B14E,0xA37EEA,0xA37F58,0xE9D7CD)},
    0xA2B0EB:(8,1),0xA37E7D:(8,1),
    **{pc:(16,1) for pc in (0x107624D,0x12E832D,0x12E88DD,0x14E7E78,0x152905D)},
    **{pc:(16,2) for pc in (0x124AE90,0x124AEB5,0x2D753E4,0x2D75417)},
    0xDE0D63:(24,2),0xDE1DBD:(24,2),0x1248F9E:(32,2),
    0x14E872A:(64,1),0x14E8743:(64,1),
    0xA2B110:(88,2),0xA37EA1:(88,2),0xA37F16:(88,2),0xE9D77A:(96,2),
    0x1248F8B:(192,2),0x3613741:(128,1),0x361375B:(704,1),
    0x361385C:(104,1),0x361386B:(72,1),0x36139DB:(152,4),
}
# Result widths at the call sites where a subsequent instruction consumes
# a result. In particular no high EAX bits are promised by Boolean callees.
RESULTS = {
    "al":(0xDE0D63,0xDE1DBD,0x107624D,0x107625E,0x1248F8B,0x1248F9E,0x124AE90,0x124AEB5,
          0x12E832D,0x12E8480,0x12E88DD,0x12E8A0A,0x14E7E78,0x14E872A,0x14E8743,0x1528F37,
          0x152905D,0x152918A,0x2D753E4,0x2D75417,0x3613741,0x361375B,0x361385C),
    "eax":(0x1076170,0x1076221,0x124AF0D,0x12C1B76,0x12E88FE,0x14E7938,0x14E79EC,0x14E7D4C,
           0x14E8053,0x14E8101,0x14E82AC,0x14E8339,0x14E853C,0x14E85F3,0x14E8765,0x1529081),
    "rax":(0xA2B0EB,0xA2B110,0xA37E7D,0xA37EA1,0xA37F16,0xDE0BB2,0xDE0C9C,0xDE1C08,0xDE1CF1,
           0x107617E,0x10761CC,0x14E7C7F,0x14E7EC9,0x14E8048,0x14E8686,0x14E8738,0x14E8813),
    "xmm0.0":(0x36139DB,),
}
RESULT = {pc:key for key,points in RESULTS.items() for pc in points}
DIRECT = {
    "al":(0x1A3D020,0xDE0A20,0xDE1A70),
    "eax":(0x27443B0,0x34B2420,0x800570,0x8023E0,0xB35B00),
    "rax":(0x14E72B0,0x14E8FF0,0x16E6BD0,0x274EC60,0x34A1410,0x3829880,0x801F30,0xB32940,0xC9FD20),
}
# ABI boundary at the enclosing return. These three callers do not
# require RAX; the next eight consume at most its low byte.
UNUSED = {0xA2B163,0xA37F68,0xE9D7F5}
LOW_ONLY = {0xDE0DC3,0xDE1E0F,0x1248FCE,0x124AF46,0x12E85C9,0x12E8BB1,0x1529331,0x2D75437}


def check(value,reason,pc):
    if not value:
        raise ValueError(reason,hex(pc))


def seeds(sites):
    for name,(kind,_,_,hit,miss) in sites.items():
        scratch = PER_SITE.get(name,SCRATCH.get(kind,("r10 xmm0 xmm1 xmm2 xmm3 xmm4 xmm5",)*2))
        for pc,names in zip((hit,miss),scratch,strict=True):
            yield pc,expand(names)|{"flags"}


def transfer(i,dirty):
    uses,defs = access(i)
    copied = set()
    op = i.mnemonic
    if op=="mov" and all(o.type==X86_OP_REG and o.size==4 for o in i.operands):
        # Carry unspecified bits through EAX -> EBX etc. Reject an
        # uninitialized low byte instead of treating it as a Boolean.
        dst,src = i.op_str.split(", ")
        unknown = dirty & units(src)
        if register(src)+".0" not in unknown:
            uses -= unknown
            copied = {register(dst)+"."+part.split(".")[1] for part in unknown}
    if op in ("movss","movsd") and i.operands[1].type==X86_OP_MEM and i.op_str.startswith("xmm"):
        # Legacy scalar memory loads also clear the high part of the XMM.
        defs |= units(i.reg_name(i.operands[0].reg))
    if op in ("cvtsi2ss","mulss","cvttss2si","ucomiss"):
        uses = {k for k in uses if not k.startswith("xmm") or k.endswith(".0")}
        if op in ("cvtsi2ss","mulss"):
            defs.add(i.reg_name(i.operands[0].reg)+".0")
        if op=="ucomiss":
            defs.add("flags")
    check(not dirty&uses,"possibly stale input "+str(sorted(dirty&uses)),i.address)
    return (dirty-defs)|copied


def arguments(i,dirty,direct=DIRECT):
    arg, = i.operands
    pc = i.address
    if arg.type==X86_OP_IMM:
        check(pc not in VIRTUAL,"missing virtual call",pc)
        if pc in RESULT:
            check(arg.imm in direct[RESULT[pc]],"result signature",pc)
        if arg.imm>=0x803000:
            return arg.imm
        check(arg.imm in IMPORTS,"unknown import",pc)
        count = 3 if arg.imm in (0x801EB0,0x8023E0,0x801C90) else 1
    else:
        check(pc in VIRTUAL and arg.type==X86_OP_MEM,"unknown virtual call",pc)
        disp,count = VIRTUAL[pc]
        base = "rcx" if pc==0x14E8743 else "rax"
        check(i.reg_name(arg.mem.base)==base and arg.mem.disp==disp and
              not arg.mem.index and not arg.mem.segment,"virtual target",pc)
    used = expand(" ".join(("rdi","rsi","rdx","rcx")[:count]))
    if pc==0x36139DB:
        used |= expand("xmm0 xmm1 xmm2")
    check(not dirty&used,"possibly stale argument",pc)
    return None


def walk(decode,starts,mode,direct=DIRECT):
    pending = list(starts)
    reached,calls,entries,returns = {},{},{},{}
    while pending:
        pc,dirty = pending.pop()
        if not dirty or dirty<=reached.get(pc,set()):
            continue
        dirty = reached[pc] = dirty|reached.get(pc,set())
        if mode=="callee" and pc in IMPORTS:
            used = "rdi rsi rdx" if pc in (0x801EB0,0x8023E0,0x801C90) else "rdi"
            check(not dirty&expand(used),"stale tail argument",pc)
            continue
        i = decode(pc)
        after = transfer(i,dirty)
        if i.group(CS_GRP_RET):
            if mode!="callee":
                check(not dirty&SAVED,"callee-saved register",pc)
                if mode=="survive":
                    check(not dirty&units("rax"),"stale return register",pc)
                elif pc not in UNUSED:
                    need = units("al" if pc in LOW_ONLY else "rax")
                    check(not dirty&need,"undefined enclosing result",pc)
                returns[pc] = dirty&units("rax")
            continue
        if i.mnemonic=="call":
            operand = i.operands[0]
            calls[pc] = dirty
            if mode!="callee":
                target = arguments(i,dirty,direct)
                if target is not None:
                    entries.setdefault(target,set()).update(dirty&ARGS)
            if operand.type==X86_OP_IMM and operand.imm in NORETURN:
                continue
            if mode=="arbitrary":
                result = RESULT.get(pc)
                returned = {result} if result=="xmm0.0" else units(result) if result else set()
                after = (after|VOLATILE)-returned
        if i.group(CS_GRP_JUMP):
            check(i.operands[0].type==X86_OP_IMM,"indirect jump",pc)
            pending.append((i.operands[0].imm,after))
        if i.mnemonic!="jmp":
            pending.append((pc+i.size,after))
    return reached,calls,entries,returns


def analyze(image,sites,direct=DIRECT):
    @lru_cache(maxsize=None)
    def decode(pc):
        i = next(dis.disasm(image[pc:pc+15],pc,count=1),None)
        check(i is not None,"unknown instruction",pc)
        return i
    sym = {}
    elf = ELFFile(io.BytesIO(image))
    dyn = elf.get_section_by_name(".dynsym")
    for rel in (".rela.plt",".rela.dyn"):
        for addr,kind,_ in struct.iter_unpack("<QQq",elf.get_section_by_name(rel).data()):
            if kind&0xffffffff in (6,7):
                sym[addr] = dyn.get_symbol(kind>>32).name
    for pc,name in IMPORTS.items():
        i = decode(pc)
        check(i.mnemonic=="jmp" and i.operands[0].mem.base==X86_REG_RIP and
              sym.get(pc+i.size+i.disp)==name,"wrong import",pc)
    result = dict(sha256=hashlib.sha256(image).hexdigest(),continuations=2*len(sites))
    for mode in ("survive","arbitrary"):
        reached,calls,entries,returns = walk(decode,seeds(sites),mode,direct)
        result[mode] = dict(pcs=len(reached),calls=len(calls),returns=len(returns))
    nested,forward,_,_ = walk(decode,entries.items(),"callee",direct)
    result["direct"] = dict(targets=len(entries),pcs=len(nested),nested_calls=len(forward),
                            pending_arguments=sum(bool(d&ARGS) for d in forward.values()))
    result["virtual_calls"] = len(VIRTUAL.keys()&calls.keys())
    result["noreturn"] = [hex(pc) for pc in sorted(calls) if decode(pc).operands[0].type==X86_OP_IMM
                          and decode(pc).operands[0].imm in NORETURN]
    result["result_widths"] = dict(Counter(RESULT[pc] for pc in sorted(calls) if pc in RESULT))
    result["potentially_unspecified_at_return"] = {hex(pc):sorted(v) for pc,v in sorted(returns.items()) if v}
    return result


def verify(stock,product):
    # The rewritten rarity continuation calls the linked C++ leaf. Its address
    # is variant-dependent, so bind it from the actual call instead of a
    # constant; every other direct target is an original helper.
    direct = {key:set(values) for key,values in DIRECT.items()}
    call = next(dis.disasm(product[0x10761CC:0x10761D1],0x10761CC))
    check(call.mnemonic=="call" and call.operands[0].type==X86_OP_IMM,"rarity leaf call",0x10761CC)
    direct["rax"].add(call.operands[0].imm)
    return {label:analyze(image,patch.SITES,direct) for label,image in (("stock",stock),("release",product))}


if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("v9",type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(),args.v9.read_bytes()),indent=2))
