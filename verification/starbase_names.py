"""Lifecycle and pointer separation for two starbase name distributors."""
from dataclasses import dataclass
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

if __package__:
    from . import fixed_access as fa, stack_argument
    from .clear_order import reach
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import fixed_access as fa
    import stack_argument
    from clear_order import reach

fc, take, dis, require = fa.fc, fa.take, fa.dis, fa.require
SLOTS = tuple(0x3b8 + 0x180*i for i in range(9))
VECTORS = (0x10b8, 0x10a0, 0x10d0, 0x1100, 0x1118)
EMPTY, EMPTY_VT = 0x47C75F0, 0x44F1468
CONTENT, KEYS = 0x45861B8, 0x44F1338
CHILD = 0x1254470


@dataclass(frozen=True)
class Route:
    kind: str
    constructor: int
    outer: int
    extent: int
    post: int
    name: int
    table: int
    release: int
    retain: int
    insert: int
    parse: int
    reset: int
    wrapper: int
    callers: tuple

    @property
    def start(self):
        return self.post+0x11b

    @property
    def end(self):
        return self.post+0x9a1


MODULE = Route("15CStarbaseModule", 0x1165830, 0x1181D80, 0x1B60, 0x115F9D0, 0x1160490,
               0x455FCF8, 0x116F840, 0x116F880, 0x1176330, 0x11859E0, 0x1183E40, 0x115F9D0,
               (0x1183808, 0x1183A48, 0x1183F5F))
BUILDING = Route("17CStarbaseBuilding", 0x116D680, 0x115AFB0, 0x1B80, 0x11678F0, 0x11683B0,
                 0x455FDA0, 0x1176690, 0x11766D0, 0x115E1C0, 0x115E370, 0x115D3F0, 0x115B110,
                 (0x115CA89, 0x115D108, 0x115D50F))
ROUTES = (MODULE, BUILDING)

def interval(slot, mod_header, row_header, alignment=8):
    """M + slot overlaps D + 168 only if the preceding headers alias.

    Test the field identity necessary at the instant of an alias. The
    shifted header is slot - 160 and is not the object's first vptr.
    """
    bias = fa.possible_bias(slot, 8, alignment)
    delta = slot % 176 - 168
    # possible_bias is relative to the start of each row, plus a whole
    # number of row strides. Shift to the two candidate *word addresses*.
    offsets = [q+delta for q in bias]
    return [q for q in offsets if q != 0 or mod_header == row_header]


def relative(elf):
    return {loc:t for loc,k,t in struct.iter_unpack("<QQq",
            elf.get_section_by_name(".rela.dyn").data()) if k == 8}


def symbol(data, elf, pc, name, dyn=False):
    ins = fc.code_at(data, pc)
    require(ins.mnemonic == "jmp" and ins.operands[0].mem.base == X86_REG_RIP, "wrong plt")
    dest = pc + ins.size + ins.disp
    rel = elf.get_section_by_name(".rela.dyn" if dyn else ".rela.plt")
    sym = elf.get_section(rel["sh_link"])
    kind = 6 if dyn else 7
    pos, = [t for loc,t,_ in struct.iter_unpack("<QQq",rel.data()) if loc == dest]
    require(pos & 0xffffffff == kind and sym.get_symbol(pos >> 32).name == name, "symbol", name)


def name_type(data, refs, table, expected):
    info = refs[table-8]
    addr = refs[info+8]
    require(data.startswith(expected.encode()+b"\0",addr), "RTTI", hex(table))
    return hex(table)


def methods(data, elf, refs):
    for pc,name in ((0x800910,"_ZnwmSt11align_val_t"),(0x8000f0,"_ZdlPvSt11align_val_t"),
                    (0x802A60,"calloc"),(0x802200,"_Znam"),(0x801eb0,"memcpy"),(0x8002b0,"memset")):
        symbol(data,elf,pc,name,pc == 0x802A60)
    for table,name in ((EMPTY_VT,"25CPdxModifierNameEmptyImpl"),(CONTENT,"16CContentModifier"),
                       (KEYS,"15CPdxHybridArrayI12ModifierTypeLj4EiE")):
        name_type(data,refs,table,name)
    require(refs[EMPTY] == EMPTY_VT and refs[EMPTY_VT] == 0xA28520 and
            refs[EMPTY_VT+8] == 0xA28530, "empty name")
    take(dis,data,0xA28520,"ret")
    take(dis,data,0xA28530,"mov rax, rdi","ret")
    for r in ROUTES:
        name_type(data,refs,r.table,
                  "30CPdxModifierNameRefCountedImplIZN18CStarbaseComponentI"+r.kind+
                  "E12PostReadInitEvEUlvE_E")
        require(refs[r.table] == r.release and refs[r.table+8] == r.retain, "reference slots")
        take(dis,data,r.retain,"mov rax, rdi","lock add dword ptr [rdi + 8], 1","ret")
        take(dis,data,r.release,"push rbx","lock sub dword ptr [rdi + 8], 1",
             f"jne {r.release+0x37:#x}","mov rbx, rdi","mov rsi, qword ptr [rdi + 0x20]",
             "lea rax, [rdi + 0x30]","cmp rsi, rax", f"je {r.release+0x29:#x}",
             "lea rdi, [rbx + 0x10]","mov rdx, qword ptr [rbx + 0x30]","add rdx, 1",
             "call 0x34a1470","mov esi, 0x40","mov rdi, rbx","pop rbx","jmp 0x8000f0",
             "pop rbx","ret")
    take(dis,data,0xEA5200,"mov rcx, qword ptr [r15 + 8]","cdqe","imul rax, rax, 0xb0",
         "lea rdx, [rcx + rax]","add rdx, 0x20","mov dword ptr [rcx + rax], 0",
         "mov qword ptr [rcx + rax + 8], 0")
    stack_argument.bindings(data,elf)
    take(dis,data,CHILD,"push r14","push rbx","push rax","cmp qword ptr [rdi + 0x30], 0",
         "je 0x1254483","add rsp, 8","pop rbx","pop r14","ret","mov rbx, rdi",
         "mov rdi, qword ptr [rsi]","cmp rdi, qword ptr [rbx + 0x5c0]","je 0x125447b",
         "mov rax, qword ptr [rdi]","call qword ptr [rax + 8]","mov r14, rax",
         "mov rdi, qword ptr [rbx + 0x5c0]","mov rax, qword ptr [rdi]","call qword ptr [rax]",
         "mov qword ptr [rbx + 0x5c0], r14","add rsp, 8","pop rbx","pop r14","ret")
    for s in (*SLOTS,0x5c0):
        require(s % 8 == 0 and interval(s, CONTENT, 0) == [] and
                interval(s, 0, 0) == [0] and interval(s, CONTENT, 0, 4) == [-4],
                "unexpected interval",s)


def frames(data, elf, starts):
    idx = dict(fc.unwind.index(elf))
    base, info = fc.unwind._info(elf)
    out = {}
    for lo in starts:
        frame = info._parse_entry_at(idx[lo]-base)
        require(frame["initial_location"] == lo, "wrong FDE")
        out[lo] = lo+frame["address_range"]
    return out


def required(data, lo, ends, points):
    seen, pred, jumps = fa.graph(data,lo,ends[lo])
    ret, = [pc for pc in seen if fc.code_at(data,pc).mnemonic == "ret"]
    for point in points:
        require(point in seen and lo not in reach(ret, {p:v for p,v in pred.items() if p != point}),
                "ordinary return bypass",hex(point))
    return pred


def producer(data, r, ends):
    start, stop = r.constructor+0x392, r.constructor+0xdbc
    pred = required(data,r.constructor,ends,[start,stop])
    require(fa.origins(data,r.constructor,pred,start,"rbx") == [("entry",r.constructor,"rdi")],
            "constructor receiver")
    # Straight-line stores to an unrolled array of modifiers. Track the
    # actual RIP-based constants and reject any rebasing or mixed write.
    targets = {s-d:value for s in SLOTS for d,value in
               ((160,CONTENT),(152,KEYS),(0,EMPTY))}
    values, written = {}, {}
    end = start
    for i in dis.disasm(data[start:stop], start):
        pc = i.address
        require(pc == end and i.mnemonic in ("mov","movabs","movups","xorps","lea","add"),
                "constructor path", hex(pc))
        end = pc+i.size
        require(pred[end] == {pc}, "alternate constructor entry", hex(end))
        dst, src = i.operands
        if dst.type == X86_OP_MEM:
            m = dst.mem
            require(not m.index and not m.segment and i.reg_name(m.base) in ("rsp","rbx"),
                    "constructor address")
            if i.reg_name(m.base) == "rsp":
                continue
            for at, value in targets.items():
                if at < m.disp+dst.size and m.disp < at+8:
                    require(at == m.disp and dst.size == 8 and i.mnemonic == "mov" and
                            values.get(i.reg_name(src.reg)) == value and at not in written,
                            "field assignment", hex(pc))
                    written[at] = pc
            continue
        reg = fc.register(i.reg_name(dst.reg))
        require(reg != "rbx", "receiver clobber")
        if i.mnemonic == "lea" and dst.size == 8 and src.mem.base == X86_REG_RIP:
            values[reg] = end+src.mem.disp
        elif i.mnemonic == "add" and i.op_str == "rdx, 0x10":
            values[reg] += 16
        else:
            values.pop(reg, None)
    require(end == stop and written.keys() == targets.keys(), "missing fields")
    # The factory's successful return hands the new aligned object to the
    # caller. Other writes through the string buffer require valid storage.
    p = r.name
    take(dis,data,p,"push rbp","push r15","push r14","push r13","push r12","push rbx","push rax",
         "mov ebp, edx","mov r15, rsi","mov r14, rdi","mov edi, 0x40","mov esi, 0x40","call 0x800910",
         "mov rbx, rax",f"lea rax, [rip + {r.table-p-0x2c:#x}]","mov qword ptr [rbx], rax",
         "mov dword ptr [rbx + 8], 1","mov dword ptr [rbx + 0xc], ebp")
    take(dis,data,p+0xbc,"mov qword ptr [r14], rbx","mov rax, r14")
    pred = required(data,p,ends,[p+0x1d,p+0x2c,p+0xbc])
    for reg,source in (("r14",("entry",p,"rdi")),("rbx",("call",p+0x1d,"rax"))):
        require(fa.origins(data,p,pred,p+0xbc,reg) == [source], "factory source")
    return {hex(s):[hex(written[s-t]) for t in (160,152,0)] for s in SLOTS}


def distribute(data,r,ends):
    p = r.start
    take(dis,data,p-17,"lea rdi, [rsp + 0x10]","lea rsi, [rsp + 0x28]","mov edx, eax",
         f"call {r.name:#x}","mov rdi, qword ptr [rsp + 0x10]")
    pred = required(data,r.post,ends,[p-5,p,r.end-22,r.end])
    require(fa.origins(data,r.post,pred,p,"r12") == [("entry",r.post,"rdi")], "post receiver")
    at = p+5
    sites = []
    for j,slot in enumerate(SLOTS):
        last = j == len(SLOTS)-1
        tail = at+(40 if last else 45)
        end = take(dis,data,at,f"cmp rdi, qword ptr [r12 + {slot:#x}]",f"je {tail:#x}",
                   "mov rax, qword ptr [rdi]","call qword ptr [rax + 8]","mov rbp, rax",
                   f"mov rdi, qword ptr [r12 + {slot:#x}]","mov rax, qword ptr [rdi]",
                   "call qword ptr [rax]",f"mov qword ptr [r12 + {slot:#x}], rbp")
        if not last:
            end = take(dis,data,end,"mov rdi, qword ptr [rsp + 0x10]")
        require(end == tail and pred[tail] == {at+8, end-(8 if last else 5)},
                "name branch", hex(at))
        sites.append(hex(at))
        at = tail
    calls = []
    for disp in VECTORS:
        head = at
        body = head+(32 if not calls else 43)
        # Skip only instruction-aligned padding between the preheader and loop.
        exit_pc = body+21
        code = take(dis,data,head,f"movsxd rbx, dword ptr [r12 + {disp+12:#x}]",
                    "test rbx, rbx", f"je {exit_pc:#x}", f"mov r15, qword ptr [r12 + {disp:#x}]",
                    "shl rbx, 3","xor ebp, ebp","lea r14, [rsp + 0x10]")
        while code < body:
            i = fc.code_at(data,code)
            require(i.mnemonic == "nop", "loop padding")
            code += i.size
        require(code == body, "bad body address")
        at = take(dis,data,body,"mov rdi, qword ptr [r15 + rbp]","mov rsi, r14",
                  f"call {CHILD:#x}","add rbp, 8","cmp rbx, rbp",f"jne {body:#x}")
        require(at == exit_pc, "wrong loop end")
        calls.append(hex(body+7))
    # Reject entries bypassing the initial holder and the checked loop edges.
    for pc in (x.address for x in dis.disasm(data[p-17:at],p-17) if x.address>p-17):
        require(all(p-17 <= src < at for src in pred[pc]), "middle entry", hex(pc))
    require(take(dis,data,r.end-22,"mov rdi, qword ptr [rsp + 0x10]",
            f"lea rax, [rip + {EMPTY-r.end+10:#x}]","cmp rdi, rax",f"je {r.end:#x}",
            "mov rax, qword ptr [rdi]","call qword ptr [rax]") == r.end, "holder release")
    return dict(comparisons=sites, children=calls, release=hex(r.end-2))

def insert(data, p):
    # Both call sites pass the length as index. On growth the prefix is all
    # old elements and the suffix has length zero. Otherwise JE skips rotation.
    take(dis,data,p,"push rbp","push r15","push r14","push r13","push r12","push rbx","sub rsp, 0x18",
         "mov ebp, esi","mov r14, rdi","movsxd r15, dword ptr [rdi + 0x14]",
         "cmp r15d, dword ptr [rdi + 0x10]",f"jne {p+0xca:#x}","lea eax, [r15 + 1]",
         "mov dword ptr [rsp + 0xc], eax","cvtsi2ss xmm0, r15d",
         f"mulss xmm0, dword ptr [rip + {0x382a004-p-0x36:#x}]")
    require(struct.unpack_from("<f", data, 0x382a004) == (1.5,), "vector growth")
    take(dis,data,p+0x36,"cvttss2si ebx, xmm0","cmp eax, ebx","cmovge ebx, eax",
         "lea rdi, [rbx*8]","mov qword ptr [rsp + 0x10], rdx","call 0x802200",
         "mov r13, rax","movsxd r12, ebp","mov rax, qword ptr [rsp + 0x10]",
         "mov rax, qword ptr [rax]","mov qword ptr [r13 + r12*8], rax",
         "mov rbp, qword ptr [r14 + 8]","lea rdx, [r12*8]","mov rdi, r13","mov rsi, rbp",
         "call 0x801eb0","lea rsi, [r12*8]","add rsi, rbp","lea rdx, [r15*8]","add rdx, rbp",
         "lea rdi, [r12*8 + 8]","add rdi, r13","sub rdx, rsi","call 0x801eb0",
         "mov dword ptr [r14 + 0x14], 0","mov rax, qword ptr [r14]","mov rdi, r14",
         "call qword ptr [rax + 0x20]","mov qword ptr [r14 + 8], r13",
         "mov dword ptr [r14 + 0x10], ebx","mov eax, dword ptr [rsp + 0xc]",
         "mov dword ptr [r14 + 0x14], eax",f"jmp {p+0x191:#x}",
         "mov rax, qword ptr [r14 + 8]","mov rcx, qword ptr [rdx]",
         "mov qword ptr [rax + r15*8], rcx","lea eax, [r15 + 1]",
         "mov dword ptr [r14 + 0x14], eax","mov rcx, qword ptr [r14 + 8]",
         "movsxd r12, ebp","lea r8, [rcx + r12*8]","lea rdx, [rcx + r15*8]",
         "cmp r8, rdx",f"je {p+0x191:#x}")
    take(dis,data,p+0x191,"shl r12, 3","add r12, qword ptr [r14 + 8]","mov rax, r12",
         "add rsp, 0x18","pop rbx","pop r12","pop r13","pop r14","pop r15","pop rbp","ret")


def loaders(data, r, ends, refs):
    mod = r == MODULE
    p = r.parse
    pred = fa.graph(data,p,ends[p])[1]
    take(dis,data,p+0x2e,"mov qword ptr [rsp + 0x10], rdi",f"jne {p+0x2b5:#x}")
    for off in (0x39,0x2ba):
        take(dis,data,p+off,"lea rax, [r12 + 0x38]","mov qword ptr [rsp + 0x20], rax")
        require(fa.origins(data,p,pred,p+off,"r12")==[("entry",p,"rdi")],"database vector")
    for offset in (0x1ed,0x44a):
        at = p+offset
        take(dis,data,at,"mov r12, qword ptr [rsp + 0x10]")
        take(dis,data,at+13,"mov edi, 1",f"mov esi, {r.extent:#x}","call 0x802a60",
             "mov rbp, rax","mov rdi, rax")
        take(dis,data,at+0x30,f"call {r.outer:#x}","cmp dword ptr [r12 + 0x68], 1",
             f"je {at+0x54:#x}","mov rdi, rbp","add rdi, 0x1968",
             "mov rax, qword ptr [rbp + 0x1968]","mov rsi, r14","call qword ptr [rax + 0x20]",
             "mov qword ptr [rsp + 0x30], rbp","mov esi, dword ptr [r12 + 0x4c]",
             "mov rdi, qword ptr [rsp + 0x20]","lea rdx, [rsp + 0x30]",f"call {r.insert:#x}")
        for point,reg in ((0x30,"rdi"),(0x54,"rbp")):
            require(fa.origins(data,p,pred,at+point,reg)==[("call",at+0x17,"rax")],
                    "lost allocation")
        for q in (at,at+0x17,at+0x30,at+0x54):
            require(p not in reach(at+0x68,{a:b for a,b in pred.items() if a!=q}),
                    "append bypass",hex(q))
    insert(data,r.insert)
    outer_call = r.outer+(0x1a if mod else 0x1b)
    pred = required(data,r.outer,ends,[outer_call])
    take(dis,data,outer_call,f"call {r.constructor:#x}")
    require(fa.origins(data,r.outer,pred,outer_call,"rdi")==[("entry",r.outer,"rdi")],
            "constructor redirect")

    reset = r.reset
    at = reset+0xc5
    take(dis,data,at,"mov rax, qword ptr [rbx]","mov rdi, rbx","call qword ptr [rax]",
         f"mov edx, {r.extent:#x}","mov rdi, rbx","xor esi, esi","call 0x8002b0",
         "mov rdi, r13","call 0x3555830","movzx r8d, bpl","mov rdi, rbx",
         "mov esi, r15d","mov rdx, r12","mov rcx, rax",f"call {r.outer:#x}")
    call = r.callers[-1]
    pred = fa.graph(data,reset,ends[reset])[1]
    for q in (at,at+0x12,at+0x2f):
        require(reset not in reach(call,{a:b for a,b in pred.items() if a!=q}),
                "reset bypass", hex(q))
    require(fa.origins(data,reset,pred,call,"rdi")==[("entry",reset,"rcx")],"reset object")
    take(dis,data,call-8,"test r14b, r14b",f"je {call+5:#x}","mov rdi, rbx",f"call {r.wrapper:#x}")
    if not mod:
        take(dis,data,0x115B11E,"mov rbx, rdi","call 0x11678f0")
    for j, (site,owner,index,count) in enumerate((
            (r.callers[0], "rbx" if mod else "r12", "rbp", "r15" if mod else "rbx"),
            (r.callers[1], "r14", "rbx", "r15"))):
        body = site-(9 if owner=="r12" else 8)
        lo = body-0x20
        take(dis,data,body,f"mov rax, qword ptr [{owner} + 0x40]",
             f"mov rdi, qword ptr [rax + {index}*8]",f"call {r.wrapper:#x}",
             f"add {index}, 1",f"cmp {count}, {index}",f"jne {body:#x}")
        pred = fa.graph(data,lo,ends[lo])[1]
        require(fa.origins(data,lo,pred,body,owner)==[("entry",lo,"rdi")],"wrong database base")
        bound = "r15d" if count=="r15" else "ebx"
        take(dis,data,lo+(5 if j else 17 if mod else 14),f"mov {bound}, dword ptr [rdi + 0x4c]",
             f"test {bound}, {bound}")
    db = "23CStarbaseModuleDatabase" if mod else "25CStarbaseBuildingDatabase"
    tables = (0x4560798,0x4560928,0x4560C60) if mod else (0x455F5B0,0x455F740,0x455FA30)
    for j,vt in enumerate(tables):
        name_type(data,refs,vt,db if not j else "25TSingleObjectGameDatabaseI"+db+r.kind+"Lb0EE")
        require(refs[vt+0x18] == r.callers[int(bool(j))]-(0x28 if mod or j else 0x29)
                and refs[vt+0x48] == r.reset,"database slots")
    return dict(allocation=[hex(p+o+0x17) for o in (0x1ed,0x44a)],size=r.extent,
                append=hex(r.insert), entries=list(map(hex,r.callers)), reset=hex(r.reset),
                tables=list(map(hex,tables)))


def analyze(data):
    elf = ELFFile(io.BytesIO(data))
    refs = relative(elf)
    methods(data,elf,refs)
    edges = {0x115B121:BUILDING.post}
    starts = {CHILD,0xA28520,0xA28530}
    for r in ROUTES:
        edges.update({q:r.wrapper for q in r.callers})
        edges[r.outer+(0x1a if r==MODULE else 0x1b)] = r.constructor
        edges[r.start-5] = r.name
        starts.update((r.constructor,r.outer,r.post,r.name,r.release,r.retain,r.reset,r.insert,
                       r.parse,r.wrapper,r.callers[1]-0x28,r.callers[0]-(0x28 if r==MODULE else 0x29)))
    targets = set(edges.values())
    discovered = set()
    for seg in elf.iter_segments():
        if seg["p_type"]=="PT_LOAD" and seg["p_flags"] & 1:
            discovered.update(fc.transfers(seg.data(),seg["p_vaddr"],targets))
    require(discovered == {(q,t,"e8") for q,t in edges.items()} and
            not targets.intersection(refs.values()),"additional receiver entry")
    ends = frames(data,elf,starts)
    out = {}
    for r in ROUTES:
        out[r.kind] = dict(loader=loaders(data,r,ends,refs), fields=producer(data,r,ends),
                           post=distribute(data,r,ends), table=hex(r.table), retain=hex(r.retain),
                           release=hex(r.release))
    return dict(routes=out, frame_count=len(ends),
                frames=sha256(b"".join(data[p:ends[p]] for p in sorted(ends))).hexdigest(),
                slots=list(SLOTS), arrays=list(VECTORS), edges=len(edges),
                scope="Normal post-read calls. Private stack slots, valid append at vector length, "
                      "paired callbacks and stable live objects. Other database producers, reload "
                      "lifetimes, aliases and arbitrary indirect entries are not inferred. "
                      "Slot overlap requires the modifier vptr and row +8 value to coincide "
                      "at the access, assuming eight-byte aligned addresses without wrap.")


def verify(stock,product):
    a = analyze(stock)
    require(a == analyze(product),"different name paths")
    return dict(images=[sha256(x).hexdigest() for x in (stock,product)],**a)


if __name__ == "__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])),indent=2))
