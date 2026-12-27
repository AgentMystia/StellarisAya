"""Check how the local proofs compose at native instruction boundaries.

The fixed-address product keeps all unrelated instructions, data and
metadata in place. Verify the conditions used to enter the small blocks,
and include the first flag killer or the original CMOV in the join.
"""
from bisect import bisect_right
from collections import Counter
from io import BytesIO
import re
from struct import iter_unpack, unpack_from

from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

from patcher import inplace, unwind
from . import compact_roots, trigger_flow
from .root_flow import require, take


DIS = compact_roots.DIS
PREFIXES = {
    "trigger_context": (0x124ae76, "movzx ecx, byte ptr [rbp + 8]", "mov rax, qword ptr [rbp + 0x28]"),
    "insert_key": (0xa2b2da, "lea rax, [rbx + r8*4]", "lea rcx, [rbx + r15*4]", "cmp rax, rcx"),
    "name_walk": (0x10761a5, "mov rax, qword ptr [rip + 0x3a4ed7c]", "mov ebx, dword ptr [rax + 0x4c]",
                  "test ebx, ebx", "jle 0x1076240"),
}


def guarded(sites):
    return {name: (obj, PREFIXES[name][0] if name in PREFIXES else start, stop, yes, no)
            for name, (obj, start, stop, yes, no) in sites.items()}


def landings(raw, frame):
    """Call-site headers for the two action encodings in the affected frames."""
    at = frame.lsda_pointer
    if at is None:
        return []
    read = trigger_flow.read_uleb
    require(raw[at] == 255 and raw[at+1] in (255, 0x9b), "unexpected LSDA base/type")
    if raw[at+1] != 255:
        _, at = read(raw, at+2, len(raw))
    else:
        at += 2
    require(raw[at] == 1, "expected ULEB encoded call sites")
    size, at = read(raw, at+1, len(raw))
    end = at + size
    require(end <= len(raw), "LSDA overrun")
    output = []
    last = 0
    while at < end:
        pos, at = read(raw, at, end)
        length, at = read(raw, at, end)
        pad, at = read(raw, at, end)
        action, at = read(raw, at, end)
        require(last <= pos <= pos+length <= frame["address_range"] and pad < frame["address_range"],
                "call-site range")
        last = pos + length
        if pad:
            output.append((frame["initial_location"] + pad, action))
    return output


def interior(regions):
    return {p for _, a, b, *_ in regions.values() for p in range(a+1, b)}


def frames(raw, sites, *, inspect_jump=None):
    """Direct and exceptional entries, including the instructions setting preconditions."""
    elf = ELFFile(BytesIO(raw))
    guarded_sites = guarded(sites)
    excluded = interior(guarded_sites)
    index = unwind.index(elf)
    base, parser = unwind._info(elf)
    checked = {}
    for name, (_, start, end, *_) in guarded_sites.items():
        if name in PREFIXES:
            require(take(DIS, raw, *PREFIXES[name]) == sites[name][1], "changed precondition", name)
        lo, off = index[bisect_right(index, (start, 1 << 40))-1]
        f = parser._parse_entry_at(off-base)
        hi = lo+f["address_range"]
        require(f["initial_location"] == lo and lo < start < end < hi, "not interior block", name)
        if hex(lo) in checked:
            continue
        body = list(DIS.disasm(raw[lo:hi], lo))
        code = {i.address: i for i in body}
        require(sum(i.size for i in body) == hi-lo, "partial frame", hex(lo))
        pads = landings(raw, f)
        require(all(p in code and p not in excluded for p, _ in pads), "unexpected landing", hex(lo))
        direct, calls = 0, []
        for i in body:
            branch, call = i.group(CS_GRP_JUMP), i.group(CS_GRP_CALL)
            if not (branch or call):
                continue
            op = i.operands[0]
            if call:
                pc = i.address+i.size
                # The only return PC in any replacement is the unchanged bcmp.
                require(pc not in excluded or pc == 0x1076226 and
                        op.type == X86_OP_IMM and op.imm == 0x8023e0, "return in edit", hex(pc))
                calls.append(hex(i.address))
            if op.type != X86_OP_IMM:
                if not call:
                    require(inspect_jump is not None and inspect_jump(i,code,excluded) is True,
                            "indirect local jump", hex(i.address))
                continue
            direct += 1
            if lo <= op.imm < hi:
                require(op.imm in code, "misaligned branch", hex(i.address))
            if op.imm in excluded:
                require(branch and any(a <= i.address < b and a < op.imm < b
                                       for _, a, b, *_ in guarded_sites.values()),
                        "guard bypass", hex(i.address))
        checked[hex(lo)] = dict(end=hex(hi), instructions=len(code), direct=direct, calls=calls,
                                landing_pads=[(hex(p), a) for p, a in pads])
    require(all(a not in excluded for a, _ in index), "interior FDE")
    require(elf.header["e_entry"] not in excluded, "interior ELF entry")
    symbols = elf.get_section_by_name(".dynsym")
    values = [sym["st_value"] for sym in symbols.iter_symbols()]
    require(excluded.isdisjoint(values), "interior dynamic symbol")
    reloc = Counter()
    for section in (".rela.plt", ".rela.dyn"):
        for at, info, addend in iter_unpack("<QQq", elf.get_section_by_name(section).data()):
            require(at not in excluded and values[info >> 32] + addend not in excluded,
                    "relocation in proof interior")
            reloc[section] += 1
    return dict(frames=checked, symbols=len(values), relocations=dict(reloc),
                guarded_entries={name: hex(a) for name, (_, a, *_) in guarded_sites.items()})


def data_references(raw, sites):
    """Direct RIP references and common signed-offset dispatch tables.

    Check every possible RIP ModR/M, including occurrences in data, for a
    displacement followed by 0..8 immediate bytes. Decode possible hits
    from their actual FDE. Check contiguous tables addressed by RIP LEA.
    This does not treat arbitrary pointer arithmetic as a proved table.
    """
    elf = ELFFile(BytesIO(raw))
    regions = guarded(sites)
    forbidden = interior(regions)
    changed = {p for _, a, b, *_ in sites.values() for p in range(a, b)}
    # An operand of up to a cache line can overlap the first edited byte.
    suspect = {p for _, a, b, *_ in sites.values() for p in range(a-63-8, b)}
    suspect.update(p for _, a, b, *_ in regions.values() for p in range(a-8, b))
    start = elf.get_section_by_name(".text")["sh_addr"]
    rx, = (p for p in elf.iter_segments() if p["p_type"] == "PT_LOAD" and p["p_flags"] & 1 and
           p["p_vaddr"] <= start < p["p_vaddr"]+p["p_filesz"])
    lo, hi = rx["p_vaddr"], rx["p_vaddr"] + rx["p_filesz"]
    require(lo == rx["p_offset"], "non-identity text")
    ro = elf.get_section_by_name(".rodata")
    first, last = ro["sh_addr"], ro["sh_addr"] + ro.data_size
    require(first == ro["sh_offset"], "non-identity constants")
    index = unwind.index(elf)
    base, parser = unwind._info(elf)
    tables, candidates, known = set(), 0, 0
    modrm = re.compile(b"[" + re.escape(bytes(range(5, 64, 8))) + b"]")
    for m in modrm.finditer(raw, lo+1, hi-4):
        k = m.start()
        address = k + 5 + unpack_from("<i", raw, k+1)[0]
        if raw[k-1] == 0x8d and first <= address < last:
            tables.add(address)
        if address not in suspect:
            continue
        candidates += 1
        entry, slot = index[bisect_right(index, (k, 1 << 40))-1]
        f = parser._parse_entry_at(slot-base)
        end = entry+f["address_range"]
        require(entry <= k < end, "RIP candidate outside function", hex(k))
        ins = next((i for i in DIS.disasm(raw[entry:end], entry)
                    if i.address <= k < i.address+i.size), None)
        require(ins is not None, "unknown PC", hex(k))
        if ins.address + ins.modrm_offset != k:
            continue
        for op in ins.operands:
            if op.type != X86_OP_MEM or op.mem.base != X86_REG_RIP:
                continue
            known += 1
            target = ins.address + ins.size + op.mem.disp
            require(0 < op.size <= 64 and target not in forbidden and
                    changed.isdisjoint(range(target, target+op.size)), "RIP operand", hex(ins.address))
    slots = 0
    nonempty = 0
    for table in tables:
        at = table
        while at+4 <= last:
            dest = table + unpack_from("<i", raw, at)[0]
            if not lo <= dest < hi:
                break
            require(dest not in forbidden, "relative table entry", hex(at), hex(dest))
            at += 4
        nonempty += int(at != table)
        slots += (at-table)//4
    return dict(rip_candidates=candidates, actual_rip_operands=known, possible_bases=len(tables),
                possible_tables=nonempty, relative_slots=slots)


def operations(raw, sites):
    """No hidden memory, SIMD, call, system or trap operation in a pure interval."""
    allowed = set("mov lea cmp add jmp jb je jne jge jl jo jno jns shr sar cqo idiv div inc xor neg "
                  "or bts bsr nop test".split())
    proof = {}
    for name, (_, start, end, *_) in sites.items():
        if name == "name_walk":
            continue
        expected = allowed | {"imul", "rol"} if name == "word_update" else allowed
        opcodes, divs = Counter(), []
        for ins in DIS.disasm(raw[start:end], start):
            opcodes[ins.mnemonic] += 1
            require(ins.mnemonic in expected and not ins.group(CS_GRP_CALL) and
                    not ins.group(CS_GRP_RET), "unexpected operation", hex(ins.address))
            if ins.mnemonic not in ("lea", "nop"):
                require(all(op.type != X86_OP_MEM for op in ins.operands),
                        "non-register input", hex(ins.address))
            if ins.mnemonic in ("div", "idiv"):
                divs.append((ins.mnemonic, hex(ins.address)))
        if name in inplace.ROOTS:
            n, guard, _, wide, *_ = compact_roots.LOOPS[name]
            x, y = {"root_a": ("rbp", "r10"), "root_b": ("r14", "r8"),
                    "root_c": ("rbp", "r8")}[name]
            require(take(DIS, raw, guard-17, f"mov rax, {x}", f"imul rax, {x}",
                         f"mov {n}, {y}", f"imul {n}, {y}", f"add {n}, rax") == guard,
                    "different squared sum", name)
            require([p for op, p in divs if op == "idiv"] == [hex(wide+5)], "signed divide PC")
        else:
            require(not divs, "unexpected possible fault")
        proof[name] = dict(opcodes=dict(opcodes), divisions=divs)
    return proof


def verify(raw, product, sites):
    results = {}
    for label, image in (("stock", raw), ("candidate", product)):
        report = frames(image, sites)
        report["data"] = data_references(image, sites)
        report["blocks"] = operations(image, sites)
        results[label] = report
    for key, frame in results["stock"]["frames"].items():
        for field in ("calls", "landing_pads", "end"):
            require(frame[field] == results["candidate"]["frames"][key][field],
                    "changed common continuation", key, field)
    return results
