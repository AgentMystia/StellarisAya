"""Which ordinary instructions can observe bit 2 of rows 597 through 599?

The address inventory is syntactic. Inspect every operand in its declared
scope, including the two out-of-line marker thunks. No inference about an
unknown alias, an arbitrary indirect entry or a concurrently replaced table.
"""
import argparse
from bisect import bisect_right
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import re
import struct
import sys

from capstone import CS_AC_READ, CS_ARCH_X86, CS_GRP_JUMP, CS_GRP_RET, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if __package__:
    from patcher import unwind
    from .contracts import access, register
    from .root_flow import require, take
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"patcher"))
    import unwind
    from contracts import access, register
    from root_flow import require, take


TABLE = 0x47C7538
ROWS = (597,598,599)
COPY = 0xEA5CA0
SHIP = 0x1CA72C0
FREE_CLEAR = 0xD4D450
ARRAY = 0x3940B70
SIZE = 0x18C
IMM_CALLERS = (0xDD71E0,0xF84870,0x1196A60,0x1196C40,0x1196D40,
               0x1196F70,0x1197070,0x1197170,0x161DD80)
dis = Cs(CS_ARCH_X86,CS_MODE_64)
dis.detail = True


def code_at(data,pc):
    ins = next(dis.disasm(data[pc:pc+15],pc,count=1),None)
    require(ins is not None,"invalid instruction",hex(pc))
    return ins


def transfers(block,base,entries):
    """Over-approximate even unaligned near branches to these entries.

    Decode the signed displacement at its own end, so instruction prefixes
    do not change the result. Embedded data may produce false positives.
    """
    for match in re.finditer(rb"[\xe8\xe9]|\x0f[\x80-\x8f]",block):
        end = match.end()+4
        if end<=len(block):
            target = base+end+struct.unpack_from("<i",block,match.end())[0]
            if target in entries:
                yield base+match.start(),target,match.group().hex()
    for target in entries:
        center = target-base-2
        for pos in range(max(0,center-127),min(len(block)-1,center+129)):
            op = block[pos]
            if (0x70<=op<=0x7f or 0xe0<=op<=0xe3 or op==0xeb) and (
                    pos+struct.unpack_from("<b",block,pos+1)[0]==center):
                yield base+pos,target,hex(op)
    for match in re.finditer(rb"\x8d(?=[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])",block):
        end = match.start()+6
        if end<=len(block):
            target = base+end+struct.unpack_from("<i",block,end-4)[0]
            if target in entries:
                yield base+match.start(),target,"lea"


def incoming(elf):
    targets = {COPY,SHIP,FREE_CLEAR}
    branches = {}
    for section in elf.iter_segments():
        if section["p_type"]!="PT_LOAD" or not section["p_flags"]&1:
            continue
        for pc,target,op in transfers(section.data(),section["p_vaddr"],targets):
            require(op=="e8" and target!=FREE_CLEAR,"extra entry",hex(pc),op,hex(target))
            branches[pc] = target
    for name in (".rela.dyn",".rela.plt"):
        for address,kind,addend in struct.iter_unpack("<QQq",elf.get_section_by_name(name).data()):
            require(addend not in targets,"additional address relocation",hex(address))
            require(not ARRAY-8<address<ARRAY+SIZE,"relocated ID array",hex(address))
    require(not any(s["st_value"] in targets for s in
                    elf.get_section_by_name(".dynsym").iter_symbols()),"exported entry")
    return branches


def routine(data,lo,hi):
    code = list(dis.disasm(data[lo:hi],lo))
    require(code and code[-1].address+code[-1].size==hi,"incomplete caller",hex(lo))
    targets = set()
    for i in code:
        if i.group(CS_GRP_JUMP):
            require(i.operands[0].type==X86_OP_IMM,"unresolved caller branch")
            targets.add(i.operands[0].imm)
    return code,targets


def constant_calls(data,lo,hi):
    code,targets = routine(data,lo,hi)
    calls = {}
    for k,call in enumerate(code):
        if (call.mnemonic!="call" or call.operands[0].type!=X86_OP_IMM
                or call.operands[0].imm!=COPY):
            continue
        for i in reversed(code[:k]):
            require(i.address+i.size not in targets,"jump bypasses source ID",hex(i.address))
            if i.mnemonic=="mov" and i.op_str.startswith("edi, ") and i.operands[1].type==X86_OP_IMM:
                value = i.operands[1].imm
                require(0<=value<ROWS[0],"unexcluded immediate ID",value)
                calls[call.address] = value
                break
            require(i.mnemonic in ("xor","mov") and
                    not any(register(i.reg_name(r))=="rdi" for r in i.regs_access()[1]),
                    "unknown source ID",hex(i.address))
        require(call.address in calls,"missing ID assignment")
    require(calls,"no copy call",hex(lo))
    return calls


def ship_sources(data,elf):
    """One initial ID, then offsets 4, 8, ..., SIZE-4. RBP holds the byte offset."""
    code,targets = routine(data,0x1CA1F70,0x1CA21A1)
    section, = [s for s in elf.iter_segments() if s["p_type"]=="PT_LOAD" and
                s["p_vaddr"]<=ARRAY and ARRAY+SIZE<=s["p_vaddr"]+s["p_filesz"]]
    require(section["p_flags"]==4 and section["p_offset"]==section["p_vaddr"],"mutable ID table")
    i = code_at(data,0x1CA2029)
    require(i.mnemonic=="lea" and i.op_str.startswith("rsi, [rip + ") and
            i.address+i.size+i.disp==ARRAY,"wrong ID table")
    jump = code_at(data,0x801EB0)
    relocs = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(relocs["sh_link"])
    require(jump.mnemonic=="jmp" and jump.operands[0].mem.base==X86_REG_RIP and
            [(r["r_info_type"],symbols.get_symbol(r["r_info_sym"]).name)
             for r in relocs.iter_relocations() if r["r_offset"]==jump.address+jump.size+jump.disp]
            ==[(7,"memcpy")],"unexpected copy routine")
    take(dis,data,0x1CA2030,"lea rdi, [rsp + 0xf8]",f"mov edx, {SIZE:#x}","call 0x801eb0",
         "lea rbx, [r14 + 0xa60]","mov esi, 0x20","mov ebp, 4","lea r15, [rsp + 0x38]",
         "lea r12, [rsp + 8]","lea r13, [rsp + 4]","nop word ptr cs:[rax + rax]",
         "nop dword ptr [rax]","mov dword ptr [rsp + 8], esi","mov rdi, r15","call 0x1ca72c0")
    take(dis,data,0x1CA20C2,"call 0x1cac5b0","test dl, dl","jne 0x1ca20d2",
         "mov ecx, dword ptr [rsp + 4]","mov dword ptr [rax + 8], ecx",
         f"cmp rbp, {SIZE:#x}","je 0x1ca20e8","mov esi, dword ptr [rsp + rbp + 0xf8]",
         "add rbp, 4","jmp 0x1ca2070")
    require({pc for pc in targets if 0x1CA2029<pc<0x1CA20E8}=={0x1CA2070,0x1CA20D2},
            "unreviewed loop target")
    for op in code:
        if op.group(CS_GRP_JUMP) and 0x1CA2029<op.operands[0].imm<0x1CA20E8:
            require(op.address in (0x1CA20C9,0x1CA20E6),"unexpected loop predecessor")
        if 0x1CA207C<=op.address<0x1CA20C2:
            require(op.mnemonic in ("mov","movzx","shr","xor","imul") and
                    not any(register(op.reg_name(r)) in ("rsp","rbp") for r in op.regs_access()[1]),
                    "unstable induction variable")
            for arg in op.operands:
                if arg.type==X86_OP_MEM:
                    require(arg.size==4 and op.op_str in ("edx, dword ptr [rsp + 8]",
                            "dword ptr [rsp + 4], eax"),"potential overwrite of copied IDs")
    ids = struct.unpack_from("<99I",data,ARRAY)
    require(SIZE==len(ids)*4 and ids[0]==32 and max(ids)<ROWS[0],"unexcluded ship ID")
    return dict(entries=len(ids),lowest=min(ids),highest=max(ids),
                sha256=hashlib.sha256(data[ARRAY:ARRAY+SIZE]).hexdigest())


def sources(data,elf,ends):
    calls = {}
    for lo in IMM_CALLERS:
        calls.update(constant_calls(data,lo,ends[lo]))
    require(len(calls)==14,"unexpected number of direct ID calls")
    require(incoming(elf)=={**dict.fromkeys(calls,COPY),0x1CA2077:SHIP},"unknown direct caller")
    take(dis,data,COPY,"push rbp","push r15","push r14","push r13","push r12","push rbx",
         "sub rsp, 0x78","mov r9, qword ptr [rip + 0x3921883]","movsxd rdi, edi",
         "movaps xmm0, xmmword ptr [rsp + 0xb0]","imul rdi, rdi, 0xb0",
         "mov ebx, dword ptr [r9 + rdi + 0xa8]")
    take(dis,data,SHIP,"push rbp","push r15","push r14","push r13","push r12","push rbx",
         "sub rsp, 0x108","mov r13, qword ptr [rip + 0x2b20260]","movsxd rax, esi",
         "imul r12, rax, 0xb0")
    for pc in (0xEA5CAE,0x1CA72D1):
        op = code_at(data,pc)
        require(pc+op.size+op.disp==TABLE,"wrong definition array")
    _,targets = routine(data,COPY,ends[COPY])
    require(not any(COPY<pc<=0xEA5CC7 for pc in targets),"source setup bypass")
    ship,targets = routine(data,SHIP,ends[SHIP])
    for op in ship:
        if op.group(CS_GRP_JUMP) and 0x1CA7544<op.operands[0].imm<=0x1CA7588:
            require(op.address==0x1CA7562 and op.operands[0].imm==0x1CA757D,
                    "rebased pointer bypass")
    take(dis,data,0x1CA7385,"mov eax, dword ptr [r13 + r12 + 0xa8]")
    take(dis,data,0x1CA7544,"lea rbx, [r12 + r13]","add rbx, 0xa8")
    take(dis,data,0x1CA7588,"mov eax, dword ptr [rbx]")
    for op in ship:
        if op.mnemonic=="call":
            continue
        writes = {register(op.reg_name(r)) for r in op.regs_access()[1]}
        if 0x1CA72E2<=op.address<0x1CA7544:
            require(not writes&{"r12","r13"},"changed ship source")
        if 0x1CA754F<=op.address<0x1CA7588:
            require("rbx" not in writes,"rebased source clobber")
    require(not any(SHIP<pc<0x1CA72E2 for pc in targets),"ship source setup bypass")
    return dict(immediates={hex(k):v for k,v in calls.items()},ship=ship_sources(data,elf))


def insensitive(data,entry,dirty,*,high=False):
    """Carry bit 2, or bits 8 and 29, until the last copy dies.

    Accept masking or unconditional overwrite. Follow both normal branch
    edges. Inline direct calls only while the difference remains live.
    No assumption that calling a function kills a volatile register.
    """
    work = [(entry,tuple(),frozenset(dirty))]
    seen,calls,masks = set(),set(),set()
    while work:
        pc,stack,diff = work.pop()
        node = pc,stack,diff
        if not diff or node in seen:
            continue
        seen.add(node)
        i = code_at(data,pc)
        fall = pc+i.size
        uses,writes = access(i)
        if i.mnemonic=="test":
            lhs,rhs = i.operands
            if lhs.type==X86_OP_REG and rhs.type==X86_OP_IMM:
                name = i.reg_name(lhs.reg)
                mask = rhs.imm << (8 if name in ("ah","bh","ch","dh") else 0)
                lanes = ((".1",0x100),(".2",0x20000000)) if high else ((".0",4),)
                for suffix,bit in lanes:
                    unit = register(name)+suffix
                    if not mask&bit and unit in uses&diff:
                        uses.discard(unit)
                        masks.add((pc,rhs.imm))
        if i.mnemonic=="shr" and i.op_str=="eax, 7" and "rax.0" in diff:
            # The changed bit is discarded, including from the new CF.
            # Check an unconditional logic operation before flags can escape.
            take(dis,data,fall,"not eax","and eax, 2")
            uses.discard("rax.0")
        require(not uses&diff,"sensitive read",hex(pc),i.mnemonic,i.op_str,uses&diff)
        remaining = diff-writes
        if not remaining:
            continue
        if i.mnemonic=="call":
            require(i.operands[0].type==X86_OP_IMM and len(stack)<4,"opaque call",hex(pc))
            calls.add((pc,i.operands[0].imm))
            work.append((i.operands[0].imm,stack+(fall,),remaining))
        elif i.group(CS_GRP_RET):
            require(stack and i.mnemonic=="ret","difference at external return",hex(pc))
            work.append((stack[-1],stack[:-1],remaining))
        else:
            if i.group(CS_GRP_JUMP):
                require(i.operands[0].type==X86_OP_IMM,"unresolved jump",hex(pc))
                work.append((i.operands[0].imm,stack,remaining))
            if i.mnemonic!="jmp":
                work.append((fall,stack,remaining))
    return dict(positions=len(seen),calls={hex(p):hex(t) for p,t in sorted(calls)},
                masked_at={hex(p):hex(m) for p,m in sorted(masks)})


def read_sites(data,regions,refs):
    """Explicit operand at [base + index + 0xa8] or one of three fixed offsets.

    No assumption that every candidate actually refers to a definition.
    """
    uses,remaining = {},set(refs)
    for lo,hi in regions:
        end = lo
        for pc,n,op,args in dis.disasm_lite(data[lo:hi],lo):
            end = pc+n
            if end in remaining:
                i = code_at(data,pc)
                require(lo==refs[end] and i.mnemonic in ("mov","lea","add") and
                        any(o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP and
                            end+o.mem.disp==TABLE for o in i.operands),"unconfirmed table reference")
                remaining.remove(end)
            if op in ("lea","nop") or "[" not in args or " + 0x" not in args or "rip" in args:
                continue
            i = code_at(data,pc)
            for arg in i.operands:
                if arg.type!=X86_OP_MEM or not arg.access&CS_AC_READ:
                    continue
                m = arg.mem
                if not m.base or m.base==X86_REG_RIP:
                    continue
                if not any(m.disp<=r*176+168<m.disp+arg.size for r in
                           ((0,*ROWS) if m.index else ROWS)):
                    continue
                require(not m.segment and m.scale==1 and m.disp%176==168,
                        "unsupported addressing",hex(pc))
                uses[pc] = i
        require(end==hi,"incomplete decode",hex(lo),hex(end))
    require(not remaining,"missing direct reference")
    return uses


def classify(data,sites):
    tests,clears,markers,registration = Counter(),[],[],[]
    ordinary = {}
    sensitive = []
    for pc,i in sorted(sites.items()):
        left,right = i.operands
        if i.mnemonic=="test":
            require(left.type==X86_OP_MEM and right.type==X86_OP_IMM and not right.imm&4,
                    "sensitive memory test",hex(pc))
            tests[hex(right.imm)] += 1
        elif i.mnemonic=="or":
            require(left.type==X86_OP_MEM and right.type==X86_OP_IMM and
                    (left.size,right.imm) in ((4,0x20000000),(4,0x20000100),(1,64)),
                    "unclassified set",hex(pc))
            if right.imm==0x20000000:
                markers.append(pc)
                # Even an unchanged marker instruction can read the
                # changed word. OR may expose it in the parity flag.
                insensitive(data,pc+i.size,{"flags"})
            else:
                registration.append(pc)
        elif i.mnemonic=="and" and left.type==X86_OP_MEM:
            require(right.type==X86_OP_IMM and right.imm==(1<<(8*left.size))-5,
                    "unexpected clear",hex(pc))
            clears.append(pc)
        elif pc==0xE9E77F:
            take(dis,data,pc-5,"mov edx, 0xffffff40","and edx, dword ptr [rax + rcx + 0xa8]")
            ordinary[hex(pc)] = dict(discarded_mask="0xbf")
        elif pc in (0xEA5CC7,0x1CA7385):
            # Proven by sources() for the listed call entries.
            continue
        elif pc==0xA25DC7:
            take(dis,data,pc,"mov eax, dword ptr [rbx + r15 + 0xa8]","test al, 4","jne 0xa25d90")
            sensitive.append(pc)
        else:
            require(i.mnemonic in ("mov","xor") and left.type==X86_OP_REG and
                    right.type==X86_OP_MEM and right.size==4 and left.size==4,
                    "unclassified load",hex(pc))
            diff = {register(i.reg_name(left.reg))+".0"}
            if i.mnemonic=="xor":
                diff.add("flags")
            ordinary[hex(pc)] = insensitive(data,pc+i.size,diff)
    require(len(markers)==49 and len(clears)==12 and len(ordinary)==9 and
            sensitive==[0xA25DC7] and registration==[0xA25BEF,0xE24A21] and
            {0xEA5CC7,0x1CA7385}<=sites.keys(),"changed consumer set")
    return dict(read_sites=len(sites),test_masks=dict(tests),marker_flags_dead=len(markers),
                clears=len(clears),independent=ordinary,bit2_branch=list(map(hex,sensitive)),
                separate_writers=list(map(hex,registration)))


def ranges(data,elf):
    """Reconstruct the direct-reference scope from the load image and FDEs.

    RIP-relative MOV (both directions), LEA and ADD with disp32 last.
    Check the actual instruction at the candidate boundary, so a data
    pattern or an immediate cannot silently admit a different range.
    """
    index = unwind.index(elf)
    addr,info = unwind._info(elf)
    ends = {}
    def extent(pc):
        lo,offset = index[bisect_right(index,(pc,1<<48))-1]
        if lo not in ends:
            f = info._parse_entry_at(offset-addr)
            require(f["initial_location"]==lo,"mismatched frame")
            ends[lo] = lo+f["address_range"]
        require(lo<=pc<ends[lo],"reference outside indexed function")
        return lo

    refs = {}
    for seg in elf.iter_segments():
        if seg["p_type"]!="PT_LOAD" or not seg["p_flags"]&1:
            continue
        base = seg["p_vaddr"]
        require(base==seg["p_offset"],"unexpected code offset")
        block = seg.data()
        for match in re.finditer(rb"[\x03\x8b\x89\x8d](?=[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])",block):
            at = match.start()
            if at+6>len(block) or base+at+6+struct.unpack_from("<i",block,at+2)[0]!=TABLE:
                continue
            refs[base+at+6] = extent(base+at)
    regions = [(lo,ends[lo]) for lo in sorted(set(refs.values()))]
    require(len(regions)==1014,"definition routines",len(regions))
    for lo in (*IMM_CALLERS,SHIP,COPY):
        require(extent(lo)==lo,"interior caller")
    return regions,ends,refs


def verify(stock,product):
    results = {}
    for role,data in (("stock",stock),("v9",product)):
        elf = ELFFile(io.BytesIO(data))
        regions,ends,refs = ranges(data,elf)
        extra = [] if role=="stock" else [(0x3829680,0x3829B00),(0x5910000,0x5910F61)]
        uses = read_sites(data,regions+extra,refs)
        ids = sources(data,elf,ends)
        paths = classify(data,uses)
        if role=="stock":
            reference = ids
            bounds = regions
            original = {i:bytes(x.bytes) for i,x in uses.items()}
        else:
            require(ids==reference,"different copy input ranges")
            require(bounds==regions,"different reference frames")
            actual = {i:bytes(x.bytes) for i,x in uses.items()}
            require({k for k,v in original.items() if actual.get(k)!=v}=={0xA37D66,0xA380F9}
                    and actual.keys()-original.keys()=={0x5910F00,0x5910F11,0x5910F40,0x5910F51},
                    "unexpected consumer change")
        results[role] = dict(sha256=hashlib.sha256(data).hexdigest(),**paths)
    return dict(routines=len(regions),ranges_sha256=hashlib.sha256(
                b"".join(struct.pack("<QQ",lo,hi) for lo,hi in regions)).hexdigest(),
                copy_sources=reference,images=results,
                scope="Explicit indexed flag operands and three fixed offsets. Assumes valid "
                      "normal entries, stable row layout and private caller scratch. Unknown "
                      "rebasing, implicit accesses and indirect entry are outside the census.")


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original",type=Path)
    parser.add_argument("v9",type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(),args.v9.read_bytes()),indent=2))
