"""Find fixed flag operands by byte interval, then classify using x86 direction.

No target address is inferred from a displacement alone. Walk the normal
predecessors of the actual use, stopping at any opaque source of the base.
"""
from collections import Counter, defaultdict
import hashlib
import io
import json
from pathlib import Path
import struct
import sys

from capstone import CS_AC_READ
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP, X86_REG_RSP
from elftools.elf.elffile import ELFFile

if __package__:
    from . import flag_consumers as fc
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import flag_consumers as fc

require, take, dis = fc.require, fc.take, fc.dis
EXTRA = ((0x3829680, 0x3829B00), (0x5910000, 0x5910F61))
PRESERVED = {"rbx", "rbp", "r12", "r13", "r14", "r15", "rsp"}
# Dispatch sequences in the frames which need a slice. Each list of
# offsets is relative to the start of its own table, including negatives.
SWITCHES = {
    0x146B456: (0x146B43A, 0x38BC990, 4, "rcx"),
    0x146B695: (0x146B679, 0x38BC9A0, 5, "rcx"),
    0x146BF25: (0x146BF09, 0x38BC9B4, 5, "rdx"),
    0x1E64461: (0x1E64442, 0x3959C48, 38, "rcx"),
}


def jump_targets(data, pc):
    require(pc in SWITCHES, "unverified indirect edge", hex(pc))
    start, base, count, reg = SWITCHES[pc]
    if count == 38:
        ops = ("add ecx, 1", "cmp ecx, 0x25", "ja 0x1e697ba",
               "mov r15, rax", "xor eax, eax")
        index, table = "rcx", "rdx"
    else:
        ops = (f"add r12d, {count-7}", f"cmp r12d, {count-1}", "ja 0x146c165")
        index, table = "r12", "rax"
    lea = take(dis, data, start, *ops)
    end = take(dis, data, lea, f"lea {table}, [rip + {base-lea-7:#x}]",
               f"movsxd {reg}, dword ptr [{table} + {index}*4]", f"add {reg}, {table}")
    require(end == pc, "dispatch gap")
    take(dis, data, pc, f"jmp {reg}")
    return {base+v for v in struct.unpack_from(f"<{count}i", data, base)}


def direction(i, pos):
    # Capstone 5.0.7 marks 0F 11 /r as a read. Memory is the destination.
    op = i.mnemonic
    if op in ("and", "or"):
        require(pos == 0, "unexpected RMW", hex(i.address))
        return "rmw"
    if op in ("mov", "movups"):
        if op == "movups":
            require(tuple(i.opcode[:2]) == (15, 17-pos), "movups direction")
        elif pos == 0:
            require(i.opcode[0] in (0x89, 0xc7), "unexpected store form")
        return "write" if pos == 0 else "read"
    require(op in ("cmp", "test", "call") or (pos == 1 and op in ("add", "imul", "movsxd")),
            "unclassified fixed access", hex(i.address))
    return "read"


def scan(data, ranges):
    sites = {}
    for lo, hi in ranges:
        end = lo
        for pc, size, op, args in dis.disasm_lite(data[lo:hi], lo):
            end = pc+size
            if op in ("nop", "lea") or "[" not in args or " + 0x" not in args or "rip" in args:
                continue
            i = fc.code_at(data, pc)
            for pos, v in enumerate(i.operands):
                if v.type != X86_OP_MEM:
                    continue
                m = v.mem
                if m.index or m.base in (0, X86_REG_RSP, X86_REG_RIP) or m.disp <= 0:
                    continue
                lanes = {k % 176 - 168 for k in range(m.disp, m.disp+v.size)
                         if 168 <= k % 176 < 172}
                if not lanes:
                    continue
                require(not m.segment and i.addr_size == 8 and pc not in sites,
                        "unexpected addressing", hex(pc))
                kind = direction(i, pos)
                if op == "test":
                    require(v.size == 1 and lanes == {0} and i.op_str.endswith(", 0x20"),
                            "changed low mask", hex(pc))
                sites[pc] = (lo, i, v, kind, bool(lanes & {1, 3}))
        require(end == hi, "short frame", hex(lo))
    return sites


def graph(data, lo, hi):
    """Use the FDE and follow jumps into v9's added code through re-entry."""
    code = {p: (s, op, args) for p, s, op, args in dis.disasm_lite(data[lo:hi], lo)}
    seen, pred, jumps = set(), defaultdict(set), {}
    work = [lo]
    while work:
        pc = work.pop()
        if pc in seen:
            continue
        seen.add(pc)
        if pc not in code:
            require(any(a <= pc < b for a, b in EXTRA), "not a frame instruction", hex(pc))
            ins = fc.code_at(data, pc)
            code[pc] = ins.size, ins.mnemonic, ins.op_str
        n, op, args = code[pc]
        edges = set()
        if op.startswith("j"):
            target = fc.code_at(data, pc).operands[0]
            if target.type == X86_OP_IMM:
                dest = target.imm
                if lo <= dest < hi or any(a <= dest < b for a, b in EXTRA):
                    edges.add(dest)
                else:
                    require(op == "jmp", "conditional exit", hex(pc))
            else:
                edges = jump_targets(data, pc)
                jumps[pc] = sorted(edges)
        require(not op.startswith("loop"), "unhandled loop")
        if op not in ("jmp", "ret", "ud2", "int3") and pc+n != hi:
            edges.add(pc+n)
        for dest in edges:
            pred[dest].add(pc)
            work.append(dest)
    for pc in jumps:
        start = SWITCHES[pc][0]
        at = start
        while at < pc:
            nxt = at+code[at][0]
            require(pred[nxt] == {at}, "dispatch interior entry", hex(nxt))
            at = nxt
        require(at == pc, "dispatch not aligned")
    return seen, pred, jumps


def origins(data, lo, pred, site, base):
    """All last definitions after undoing plain copies, not a points-to oracle."""
    work, seen, roots = [(site, base)], set(), set()
    while work:
        pc, reg = work.pop()
        if (pc, reg) in seen:
            continue
        seen.add((pc, reg))
        if pc == lo:
            roots.add(("entry", pc, reg))
        for q in pred[pc]:
            i = fc.code_at(data, q)
            if i.mnemonic == "call":
                if reg in PRESERVED:
                    work.append((q, reg))
                else:
                    roots.add(("call", q, reg))
                continue
            writes = {fc.register(i.reg_name(r)) for r in i.regs_access()[1]}
            if reg not in writes:
                work.append((q, reg))
                continue
            kind = "computed"
            if i.mnemonic.startswith("cmov"):
                work.append((q, reg))
            if i.mnemonic == "mov" or i.mnemonic.startswith("cmov"):
                dst, src = i.operands
                if dst.type == X86_OP_REG and i.reg_name(dst.reg) == reg and dst.size == 8:
                    if src.type == X86_OP_REG:
                        work.append((q, i.reg_name(src.reg)))
                        continue
                    if src.type == X86_OP_MEM:
                        m = src.mem
                        kind = "load"
                        if not m.index and not m.segment:
                            if m.base == X86_REG_RIP:
                                kind = "table" if q+i.size+m.disp == fc.TABLE else "global"
                            elif m.base == X86_REG_RSP:
                                kind = "stack"
            roots.add((kind, q, reg))
    require(roots, "no definition", hex(site))
    return sorted(roots)


def possible_bias(disp, width, alignment):
    """M - (T + 176*(i-k)) for an overlap with row i, k = disp // 176.

    Addresses are integers without wrap. The base difference must be
    aligned. A 4-byte flag starts at 168 within each definition.
    """
    require(width > 0 and alignment > 0 and 176 % alignment == 0, "bad layout")
    lo = 169 - width - disp % 176
    hi = 171 - disp % 176
    first = lo + (-lo) % alignment
    return list(range(first, hi+1, alignment))


def allocation(data, elf):
    take(dis, data, 0x801F30, "jmp qword ptr [rip + 0x3fc5062]")
    slot = 0x801F36 + 0x3FC5062
    relocs = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(relocs["sh_link"])
    entry, = [r for r in relocs.iter_relocations() if r["r_offset"] == slot]
    require(entry["r_info_type"] == 7 and
            symbols.get_symbol(entry["r_info_sym"]).name == "_Znwm", "allocation binding")
    for pc in (0x222C5AC, 0x222CB80):
        take(dis, data, pc-5, "mov edi, 0x2b8", "call 0x801f30", "mov rbx, rax")


def header_stores(data):
    """Separate whole header updates from stores through string buffers."""
    direct, buffers, calls = {}, [], {}
    for lo, hi in ((0x9741F0, 0x9742AF), (0x9742B0, 0x974398)):
        seen, pred, _ = graph(data, lo, hi)
        for pc in sorted(seen):
            i = fc.code_at(data, pc)
            require(i.mnemonic in {"add", "call", "cmovae", "cmovb", "cmp", "jbe", "je", "jmp",
                    "jne", "js", "lea", "mov", "movabs", "pop", "push", "ret", "test", "xor"},
                    "unexpected string instruction", hex(pc))
            if i.mnemonic == "call":
                calls[pc] = i.op_str
            for pos, v in enumerate(i.operands):
                if v.type != X86_OP_MEM or i.mnemonic in ("lea", "nop", "cmp"):
                    continue
                require(i.mnemonic == "mov" or (pos == 1 and i.mnemonic == "add"),
                        "unclassified string access", hex(pc))
                if pos != 0:
                    continue
                m = v.mem
                require(not m.segment, "string segment")
                if v.size == 1:
                    buffers.append(hex(pc))
                    continue
                require(v.size == 8 and not m.index and m.disp in (16, 24, 32),
                        "unexpected string store", hex(pc))
                source = origins(data, lo, pred, pc, i.reg_name(m.base))
                require(source in ([("entry", lo, "rdi")], [("entry", lo, "rsi")]),
                        "unknown header", hex(pc))
                direct[hex(pc)] = [source[0][2], m.disp]
    require(len(direct) == 10 and len(buffers) == 5, "changed assignment stores")
    require(Counter(calls.values()) == Counter({"0x34a1470":2, "0x801eb0":2,
            "0x9742b0":1, "0x34a1410":1, "0x800460":1}), "assignment calls")
    return dict(header=direct, character=buffers, calls={hex(x):y for x,y in calls.items()})


def copy_prefix(data, roots):
    """Bind the caller's +8 initialization to the callee's +168 store."""
    take(dis, data, 0xA3EA23, "call 0xa2acb0")
    take(dis, data, 0xA2ACCF, "mov al, byte ptr [rsi + 0xb0]",
         "mov byte ptr [rdi + 0xb0], al", "mov eax, dword ptr [rsi + 0xa8]",
         "mov dword ptr [rdi + 0xa8], eax")
    intervals = []
    for lo, hi in ((0xA3E9AE, 0xA3EA23), (0xA2ACB0, 0xA2ACE1)):
        end = lo
        for i in dis.disasm(data[lo:hi], lo):
            end = i.address+i.size
            writes = {fc.register(i.reg_name(r)) for r in i.regs_access()[1]}
            require(not writes & {"rdi", "rsi"} and i.mnemonic in
                    ("mov", "movabs", "lea", "movups", "xor", "xorps", "push", "sub"),
                    "unstable argument", hex(i.address))
            dest = i.operands[0]
            if dest.type == X86_OP_MEM:
                m = dest.mem
                require(i.mnemonic in ("mov", "movups") and not m.segment and not m.index,
                        "unknown construction store")
                if m.base != X86_REG_RSP:
                    require(i.reg_name(m.base) == "rdi" and m.disp >= 16,
                            "overwritten key table", hex(i.address))
                    intervals.append([m.disp, m.disp+dest.size])
        require(end == hi, "truncated construction")
    pairs = {0xA2585E:(0xA25850, "rdi"), 0xA2ACDB:(0xA2ACB0, "rsi"),
             0xA2ACE1:(0xA2ACB0, "rdi"), 0xA37E41:(0xA37C90, "rdi")}
    for pc, (lo, reg) in pairs.items():
        require(roots[pc] == [("entry", lo, reg)], "unexpected receiver", hex(pc))
        i = fc.code_at(data, pc)
        v, = [x for x in i.operands if x.type == X86_OP_MEM]
        require(v.size == 4 and v.mem.disp == 168 and not v.mem.index, "receiver layout")
    return dict(arguments={hex(pc):reg for pc, (_, reg) in pairs.items()},
                destination_prefix=intervals, call="0xa3ea23")


def headers(data, roots):
    """Check concrete producers of two different +8 fields.

    These are witnesses for the field predicates. They do not imply every
    argument is a live modifier, or every lifecycle preserves either field.
    """
    take(dis, data, 0xA3E9A3, "lea rax, [rip + 0x3ab298e]", "mov qword ptr [rdi + 8], rax",
         "lea rax, [rdi + 0x20]", "mov qword ptr [rdi + 0x10], rax")
    require(0xA3E9AA + 0x3AB298E == 0x44F1338, "modifier table")
    require(struct.unpack_from("<Q", data, 0x44F1330-4096)[0] == 0x44F1360 and
            struct.unpack_from("<Q", data, 0x44F1368-4096)[0] == 0x385AF50 and
            data.startswith(b"15CPdxHybridArrayI12ModifierTypeLj4EiE\0", 0x385AF50),
            "key array type")
    take(dis, data, 0xEA5200, "mov rcx, qword ptr [r15 + 8]", "cdqe", "imul rax, rax, 0xb0",
         "lea rdx, [rcx + rax]", "add rdx, 0x20", "mov dword ptr [rcx + rax], 0",
         "mov qword ptr [rcx + rax + 8], 0", "mov qword ptr [rcx + rax + 0x10], rdx")
    take(dis, data, 0x976CB0, "push r15", "push r14", "push r12", "push rbx", "push rax",
         "cmp rsi, rdx", "je 0x976e5d", "mov r12, rcx", "mov r14, rdx", "mov r15, rsi",
         "sub r12, -0x80", "add r15, 0x60", "jmp 0x976cfe")
    take(dis, data, 0x976CE0, "add r12, 0xb0", "add r15, 0xb0", "add rbx, 0x90",
         "cmp rbx, r14", "je 0x976e5d", "movups xmm0, xmmword ptr [r15 - 0x60]",
         "movups xmmword ptr [r12 - 0x80], xmm0")
    take(dis, data, 0xEA2F27, "mov rbp, qword ptr [rip + 0x392460a]", "movsxd rax, r14d",
         "imul rbx, rax, 0xb0", "lea rdi, [rbx + rbp]", "lea rsi, [rsp + 0x38]", "call 0x9741f0")
    take(dis, data, 0x97420F, "mov rax, qword ptr [rbx + 8]", "cmp qword ptr [r14 + 8], rax",
         "jne 0x974275")
    take(dis, data, 0x974275, "mov rdi, r14", "mov rsi, rbx", "call 0x9742b0")
    direct, child = [], []
    for pc, src in ((0x27401A5, 0x27401A0), (0x2740785, 0x2740780),
                    (0x2740D66, 0x2740D60), (0x27411C6, 0x27411C0)):
        left = pc < 0x2740D66
        reg, limit, value = ("rdx", "ecx", "r8d") if left else ("rcx", "r9d", "r11d")
        require(roots[pc] == [("entry", src, reg)], "modifier argument", hex(pc))
        base = take(dis, data, pc, f"mov {value}, dword ptr [{reg} + 0xa8]",
                    f"cmp {value}, {limit}", f"cmovg {value}, {limit}",
                    f"lea {'r9' if left else 'r10'}, [{reg} + 0xa0]")
        table = "rax" if left else "r9"
        idx, out, short = ("rsi", "rcx", "esi") if left else ("rdx", "rax", "edx")
        take(dis, data, base, f"mov {table}, qword ptr [rip + {fc.TABLE-base-7:#x}]",
             f"movsxd {idx}, {short}", f"imul {out}, {idx}, 0xb0",
             f"mov eax, dword ptr [{table} + {out} + 0x9c]")
        direct.append(hex(pc))
    for pc, src in ((0x27405C8, 0x27404EC), (0x2740BA8, 0x2740ACC),
                    (0x27410C8, 0x2740FF6), (0x2741528, 0x2741456)):
        reg, owner, value = ("r10", "r13", "r8d") if pc < 0x2741000 else ("rcx", "r12", "r9d")
        require(roots[pc] == [("load", src, reg)], "child argument", hex(pc))
        take(dis, data, src, f"mov {reg}, qword ptr [{owner} - 0x10]")
        take(dis, data, pc, f"mov {value}, dword ptr [{reg} + 0xa8]",
             f"mov eax, dword ptr [rsp + 0x1c]", f"cmp {value}, eax", f"cmovge {value}, eax")
        child.append(hex(pc))
    require(possible_bias(168, 4, 4) == [0], "unexpected partial overlap")
    return dict(assignment=header_stores(data), copy=copy_prefix(data, roots),
                roots=direct, children=child, field=8, initialized=0, key_array="0x44f1338",
                condition="At the actual access, both bases are 4-aligned and their +8 qwords differ.")


def summarize(data, extra):
    elf = ELFFile(io.BytesIO(data))
    ranges, _, _ = fc.ranges(data, elf)
    sites = scan(data, ranges+list(extra))
    ends = dict(ranges)
    allocation(data, elf)
    roots, switches, fixed, fresh, dispatch, biases = {}, {}, {}, [], [], defaultdict(list)
    count, counts = Counter(), Counter()
    raw, missed, misread, records = [], [], [], {}
    previous = None
    for pc, (lo, i, v, kind, high) in sorted(sites.items()):
        at = hex(pc)
        if high:
            count[kind] += 1
            if v.access & CS_AC_READ:
                raw.append(at)
                if kind == "write":
                    misread.append(at)
            else:
                require(kind == "write", "unexpected skipped read")
                missed.append(at)
        if i.mnemonic == "test":
            continue
        if previous != lo:
            previous = lo
            seen, pred, jumps = graph(data, lo, ends[lo])
            switches.update({hex(k): len(w) for k, w in jumps.items()})
        require(pc in seen, "unreached use", at)
        base = i.reg_name(v.mem.base)
        sources = origins(data, lo, pred, pc, base)
        roots[pc] = sources
        kinds = {source[0] for source in sources}
        counts["+".join(sorted(kinds))] += 1
        disp = v.mem.disp
        records[at] = dict(mode=kind, width=v.size, displacement=disp, register=base,
                           origins=[f"{t} {q:#x} {r}" for t, q, r in sources])
        if "table" in kinds:
            require(kinds == {"table"} and kind == "rmw", "direct base conflict", at)
            row, off = divmod(disp, 176)
            mask = i.operands[1].imm & ((1 << (8*v.size))-1)
            effect = (i.mnemonic, v.size, off, mask)
            expected = {597: ("and", 4, 168, 0xfffffffb), 598: ("and", 1, 168, 0xfb),
                        599: ("and", 1, 168, 0xfb), 234: ("or", 1, 168, 64),
                        604: ("or", 1, 168, 64), 34: ("or", 4, 168, 1024),
                        41: ("or", 1, 169, 4), 51: ("or", 1, 169, 4)}
            require(expected.get(row) == effect, "unexpected direct update", at)
            fixed[at] = row
            continue
        require(kind != "rmw" and disp//176 <= 285, "new fixed operand", at)
        bias = tuple(possible_bias(disp, v.size, 8))
        biases[bias].append(at)
        if sources in ([("call", 0x222C5AC, "rax")], [("call", 0x222CB80, "rax")]):
            require(kind == "write" and 0 <= disp <= 0x2b8-v.size and
                    pred[sources[0][1]] == {sources[0][1]-5}, "allocation bounds")
            fresh.append(at)
        if i.mnemonic == "call":
            require(kinds == {"load"} and v.size == 8, "slot source")
            dispatch.append(at)
    require(len(sites) == 773 and len(roots) == 153 and len(fixed) == 17 and
            len(fresh) == 6 and len(dispatch) == 8 and len(switches) == 4, "fixed inventory")
    require(len(raw) == 123 and len(missed) == 15 and len(misread) == 5 and
            count == {"read":111, "rmw":7, "write":20}, "direction inventory", count)
    require({b:len(v) for b,v in biases.items()} == {(0,):127, (-8,0):6, (0,8):3}, "bias sets")
    return dict(candidates=len(sites), masked=len(sites)-len(roots), sliced=len(roots),
                frames=len({lo for lo,i,*_ in sites.values() if i.mnemonic != "test"}),
                high=dict(count), read_filter=raw, missed_stores=missed, false_reads=misread,
                origin_counts=dict(sorted(counts.items())), table=fixed, switches=switches,
                fresh_stores=fresh, dispatch_slots=dispatch, modifier=headers(data, roots),
                vector_biases={k:list(b) for b, group in biases.items() if b != (0,) for k in group},
                unique_bias=len(biases[(0,)]), precedes_row_284=[at for at in biases[(0,)]
                if records[at]["displacement"]//176 > 284], details=records), {
                    p:bytes(i.bytes) for p, (_, i, *_) in sites.items()}


def verify(stock, product):
    report, codes = summarize(stock, ())
    newer, v9codes = summarize(product, EXTRA)
    require(codes == v9codes and report == newer, "different fixed access evidence")
    return dict(images=[hashlib.sha256(data).hexdigest() for data in (stock, product)], **report,
                scope="Positive constant displacement, no index, non-RSP integer base, explicit "
                      "operand intersecting bytes 168..171 mod 176 in direct-reference frames. "
                      "Normal intra-frame flow with linked v9 blocks and SysV preservation. "
                      "Source cuts do not imply separation. Layout and allocation predicates "
                      "must hold through each use. Unaligned, rebased and implicit aliases, "
                      "exceptions and lifetime changes are not discharged.")


if __name__ == "__main__":
    print(json.dumps(verify(*(Path(n).read_bytes() for n in sys.argv[1:])), indent=2))
