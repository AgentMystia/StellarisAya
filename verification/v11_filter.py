"""Structural checks for the guarded v11 copy, merge and insertion paths.

The behavioral evidence lives in ordered_copy.replay, header_exclusion.witness
and the v11 suite. This module pins the instruction-level contract: the site
jump, the alias guard's register set, the original-loop fallback, the four
ordered stores per accepted row, and the append_pair guard that keeps the
fallback equal to the unmodified helpers.
"""
import io
from itertools import combinations

from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

if __package__:
    from . import append_alias as aa
    from .blocks import B, END, HEAP, SP, q
else:
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import append_alias as aa
    from blocks import B, END, HEAP, SP, q

check, dis, sequence = aa.check, aa.dis, aa.sequence
ENTRY, MISS, APPEND = 0xA2ADF6, 0xA2AE0D, 0xA2AE3B


def decode(dis, image, pc):
    ins = next(dis.disasm(image[pc:pc + 15], pc, count=1), None)
    check(ins is not None, ("invalid instruction", hex(pc)))
    return ins


def fast_range(image):
    elf = ELFFile(io.BytesIO(image))
    sec = elf.get_section_by_name(".text.aya")
    check(sec is not None and sec["sh_addr"] == 0x5910000, "missing fast page")
    return sec["sh_addr"], sec["sh_addr"] + sec["sh_size"]


def redirect(image, site):
    i = decode(dis, image, site)
    check(i.mnemonic == "jmp" and i.operands[0].type == X86_OP_IMM, ("redirect", hex(site)))
    return i.operands[0].imm


def guard(image, start, miss, mode):
    """Recover both endpoints of every unsigned disjointness comparison.

    Each successful edge skips the remaining comparison and the miss jump.
    The fallthrough on failure cannot write memory or update the caller's
    live inputs. Use the same nonwrapping domain as prove_guard().
    """
    d, s, keys, rows = aa.D, aa.SOURCE, aa.KEYS, aa.ROWS
    n, src, cell = aa.Expr("", "n", 1), aa.Expr("source_rows"), aa.Expr("table_cell")
    regs = dict(rbp=d, r14=s, r12=n)
    loads = {(d.plus(16), 8): keys, (d.plus(56), 8): rows}
    intervals = {"header1": (d.plus(16), d.plus(32)), "header2": (d.plus(56), d.plus(72))}
    scratch = {"r8", "r9", "r10", "r11"}
    if mode == "filter":
        scratch |= {"rcx", "rdx"}
        loads[s.plus(56), 8] = src
        intervals.update(keys=(keys, keys.add(n.scaled(4))),
                         records=(rows, rows.add(n.scaled(16))),
                         source=(src, src.add(n.scaled(16))),
                         descriptor=(s.plus(56), s.plus(72)), table=(cell, cell.plus(8)))
    else:
        k, r = keys.add(aa.K.scaled(4)), rows.add(aa.R.scaled(16))
        intervals.update(keys=(k, k.plus(4)), records=(r, r.plus(16)))
        if mode == "merge":
            regs = dict(r12=d, r14=s, rsi=aa.K)
            loads[d.plus(68), 4] = aa.R
            intervals["source"] = (s, s.plus(16))
        else:
            regs = dict(rbp=d, rdi=keys, rsi=aa.K, rdx=aa.R)
            intervals = dict(keys=intervals["keys"], records=intervals["records"],
                             headers=(d.plus(16), d.plus(72)))

    expected = {frozenset(pair) for pair in combinations(intervals, 2)}
    expected.discard(frozenset(("header1", "header2")))
    if mode == "copy":
        expected.remove(frozenset(("keys", "records")))
    names = {span: name for name, span in intervals.items()}
    pc = start

    def setup(i):
        dst, arg = i.operands
        check(dst.type == X86_OP_REG and i.mnemonic in ("lea", "mov", "add", "shl"),
              ("guard operation", hex(i.address)))
        name = aa.register(i.reg_name(dst.reg))
        check(name in scratch and i.addr_size == 8, ("guard clobber", name))
        if i.mnemonic in ("mov", "lea"):
            check(arg.type == X86_OP_MEM and not arg.mem.segment, "guard source")
            m = arg.mem
            if i.reg_name(m.base) == "rip":
                check(i.mnemonic == "lea" and not m.index and mode == "filter" and
                      i.address + i.size + m.disp == 0x47c7538, "definition cell")
                value = cell
            else:
                value = aa.Expr(constant=m.disp)
                if m.base:
                    value = value.add(regs[i.reg_name(m.base)])
                if m.index:
                    value = value.add(regs[i.reg_name(m.index)].scaled(m.scale))
                if i.mnemonic == "mov":
                    check((value, arg.size) in loads, ("guard load", hex(i.address)))
                    value = loads[value, arg.size]
        elif i.mnemonic == "shl":
            check(arg.type == X86_OP_IMM and arg.imm == 4, "row stride")
            value = regs[name].scaled(16)
        else:
            check(arg.type == X86_OP_REG and arg.size == 8, "guard add")
            rhs = regs[i.reg_name(arg.reg)]
            value = regs[name].scaled(2) if rhs == regs[name] else regs[name].add(rhs)
        check(dst.size == (4 if i.mnemonic == "mov" and value == aa.R else 8),
              "guard operand width")
        regs[name] = value

    seen = []
    while expected:
        conditional = set()
        comparisons = []
        targets = []
        for part in range(2):
            i = decode(dis, image, pc)
            while i.mnemonic != "cmp":
                # In append_pair the second bound is formed after the first
                # conditional jump. Its register is dead at the join.
                if part:
                    check(mode == "copy" and i.mnemonic == "lea" and
                          i.reg_name(i.operands[0].reg) in ("r8", "r10"), "skip clobber")
                    conditional.add(i.reg_name(i.operands[0].reg))
                setup(i)
                pc += i.size
                i = decode(dis, image, pc)
            check(all(a.type == X86_OP_REG and a.size == 8 for a in i.operands), "guard cmp")
            comparisons.append(tuple(regs[i.reg_name(a.reg)] for a in i.operands))
            pc += i.size
            j = decode(dis, image, pc)
            check(j.mnemonic == "jbe" and j.operands[0].type == X86_OP_IMM, "unsigned endpoint")
            targets.append(j.operands[0].imm)
            pc += j.size
        pc = sequence(image, pc, f"jmp {miss:#x}")
        check(targets == [pc, pc], ("disjoint skip", hex(pc)))
        (a_end, b_start), (b_end, a_start) = comparisons
        pair = frozenset((names.get((a_start, a_end)), names.get((b_start, b_end))))
        check(pair in expected, ("guard endpoints", mode, hex(pc), comparisons))
        expected.remove(pair)
        seen.append("/".join(sorted(pair)))
        for name in conditional:
            del regs[name]
    return dict(start=start, end=pc, miss=miss, comparisons=seen)


def stack_filter(image, at, miss):
    branch = f"jb {miss:#x}"
    pc = sequence(image, at, "mov r8, qword ptr [rbp + 0x10]", "lea r10, [r12*4 + 0xc7]",
                  "lea r11, [r8 + r12*4 + 0x7f]", "sub r11, rsp", "cmp r11, r10", branch,
                  "lea rdx, [r12*8]", "add rdx, rdx", "lea r10, [rdx + 0xc7]")
    for base in ("rbp", "r14"):
        pc = sequence(image, pc, f"mov r8, qword ptr [{base} + 0x38]",
                      "lea r11, [r8 + rdx + 0x7f]", "sub r11, rsp", "cmp r11, r10", branch)
    return pc


def compact_guard(image, start, miss, mode):
    """Check decoded distances against the actual slot and descriptor widths."""
    merge = mode == "merge"
    base = "r12" if merge else "rbp"
    slots = {"r8":4, "r9":16}
    if merge:
        slots["r14"] = 16
        pc = sequence(image, start, "mov r8, qword ptr [r12 + 0x10]", "lea r8, [r8 + rsi*4]",
                      "mov r9d, dword ptr [r12 + 0x44]", "shl r9, 4", "add r9, qword ptr [r12 + 0x38]")
        headers = [(16,16),(56,16)]
    else:
        pc = sequence(image, start, "lea r8, [rdi + rsi*4]", "mov r9, rdx", "shl r9, 4",
                      "add r9, qword ptr [rbp + 0x38]")
        headers = [(16,56)]
    pairs = [(a,base,o,m) for a in slots for o,m in headers]
    if merge:
        pairs.extend([("r8","r14",0,16), ("r9","r14",0,16), ("r8","r9",0,16)])
    pairs.extend((a,"rsp",-128,216 if merge else 200) for a in slots)
    fail = miss
    extended = {}
    for j, (a,b,off,m) in enumerate(pairs):
        if a=="r14" and b=="rsp" and decode(dis,image,pc).op_str=="r11, [r15 + 0x7f]":
            pc = sequence(image,pc,"lea r11, [r15 + 0x7f]", "sub r11, rsp", "lea r10, [r15 + 0xd7]",
                          "sub r10, r14", "cmp r11, r10", f"jb {fail:#x}")
            extended["source_range"] = "[r14,r15)"
            continue
        displacement = slots[a]-1-off
        sign = "+" if displacement >= 0 else "-"
        literal = str(abs(displacement)) if abs(displacement)<10 else hex(abs(displacement))
        pc = sequence(image, pc, f"lea r11, [{a} {sign} {literal}]", f"sub r11, {b}",
                      f"cmp r11, {slots[a]+m-1:#x}")
        if merge and j == 0:
            fail = decode(dis,image,pc).operands[0].imm
            sequence(image,fail,f"jmp {miss:#x}")
        pc = sequence(image, pc, f"jb {fail:#x}")
    key = "rdi" if merge else "qword ptr [rsp + 0x40]"
    row = 0x48 if merge else 0x38
    pc = sequence(image, pc, f"lea r10, [{base} + 8]", f"cmp {key}, r10", f"jne {fail:#x}",
                  f"lea r10, [{base} + 0x30]", f"cmp qword ptr [rsp + {row:#x}], r10", f"jne {fail:#x}")
    if not merge and decode(dis,image,pc).op_str=="r10, [r13 + 0x10]":
        pc = sequence(image,pc,"lea r10, [r13 + 0x10]","cmp r12, r10")
        skip = decode(dis,image,pc)
        check(skip.mnemonic=="jbe" and skip.operands[0].type==X86_OP_IMM,"last row")
        pc = sequence(image,pc+skip.size,"mov r11, qword ptr [r14 + 0x38]",
                      "lea r11, [r11 + r12 + 0x7f]", "sub r11, rsp", "lea r10, [r12 + 0xc7]",
                      "cmp r11, r10", f"jb {fail:#x}")
        check(pc==skip.operands[0].imm,"last row target")
        extended["source_range"] = "[source,source+r12) if r13+16<r12"
    return dict(start=start,end=pc,miss=miss,comparisons=pairs,**extended)


def instructions(stock, candidate):
    sequence(stock, ENTRY, "shl r12, 4", "xor r13d, r13d", "jmp 0xa2ae0d")
    aa.callers(stock, False)
    stack = stock[0xa2ae16:0xa2ae24] == candidate[0xa2ae16:0xa2ae24]
    aa.callers(candidate, True, v11="v11s" if stack else True)
    lo, hi = fast_range(candidate)
    target = redirect(candidate, ENTRY)
    check(lo <= target < hi, "filter target")
    code = list(dis.disasm(candidate[target:hi], target))
    slow = [i.address for i, j in zip(code, code[1:]) if i.mnemonic == "shl"
            and i.op_str == "r12, 4" and j.mnemonic == "jmp" and j.op_str == "0xa2ae0d"]
    check(len(slow) == 1, "filter fallback")
    fallback, = slow
    at = sequence(candidate, target, "xor r13d, r13d",
                  "cmp r12d, dword ptr [rbp + 0x18]", f"jg {fallback:#x}",
                  "cmp r12d, dword ptr [rbp + 0x40]", f"jg {fallback:#x}",
                  "mov ecx, dword ptr [rbp + 0x1c]", "or ecx, dword ptr [rbp + 0x44]",
                  f"jne {fallback:#x}", "cmp r12d, 8", f"jb {fallback:#x}")
    first = at
    if stack:
        at = stack_filter(candidate, at, fallback)
    copy_guard = guard(candidate, at, fallback, "filter")
    if stack:
        copy_guard["start"] = first
        copy_guard["comparisons"].extend(("keys/frame","records/frame","source/frame"))
    shift = copy_guard["end"]
    at = sequence(candidate, shift, "shl r12, 4", "xor edx, edx",
                  "mov r8, qword ptr [rbp + 0x10]", "mov r9, qword ptr [rbp + 0x38]",
                  "mov rdi, qword ptr [r14 + 0x38]")
    load = decode(dis, candidate, at)
    check(load.mnemonic == "mov" and load.op_str.startswith("rax, qword ptr [rip")
          and at + load.size + load.operands[1].mem.disp == 0x47c7538, "table reload")
    loop = at + load.size
    while (i := decode(dis, candidate, loop)).mnemonic == "nop":
        loop += i.size
    step = next(i.address for i in code if i.address >= loop and i.mnemonic == "add"
                and i.op_str == "r13, 0x10")
    done = sequence(candidate, loop, "movups xmm0, xmmword ptr [rdi + r13]",
                    "movhlps xmm1, xmm0", "movd esi, xmm1", "movsxd rcx, esi",
                    "imul rcx, rcx, 0xb0", "mov ecx, dword ptr [rax + rcx + 0x9c]",
                    "test ecx, r15d", f"je {step:#x}", "test ecx, ebx", f"jne {step:#x}",
                    "mov dword ptr [r8 + rdx*4], esi", "inc edx", "mov dword ptr [rbp + 0x1c], edx",
                    "movups xmmword ptr [r9], xmm0", "add r9, 0x10", "mov dword ptr [rbp + 0x44], edx",
                    "add r13, 0x10", "cmp r12, r13", f"jne {loop:#x}")
    check(sequence(candidate, done, "jmp 0xa2afa8") == fallback, "fast exit")

    pair = redirect(candidate, APPEND)
    check(0x3829680 <= pair < 0x382a000, "append target")
    at = sequence(candidate, pair, "mov esi, dword ptr [rbp + 0x1c]",
                  "cmp esi, dword ptr [rbp + 0x18]")
    miss = decode(dis, candidate, at).operands[0].imm
    at = sequence(candidate, at, f"jae {miss:#x}", "mov edx, dword ptr [rbp + 0x44]",
                  "cmp edx, dword ptr [rbp + 0x40]", f"jae {miss:#x}", "mov rdi, qword ptr [rbp + 0x10]")
    spill = [] if stack else ["movaps xmmword ptr [rsp + 0x10], xmm0"]
    sequence(candidate, miss, *spill,
             "mov rdi, qword ptr [rsp + 0x40]", "jmp 0xa2ae43")
    merge = redirect(candidate, 0xa37d20)
    check(lo <= merge < hi, "merge target")
    merge_at = sequence(candidate, merge, "mov rdi, qword ptr [rsp + 0x50]")
    tail = compact_guard if stack else guard
    guards = dict(copy=tail(candidate, at, miss, "copy"),
                  merge=tail(candidate, merge_at, 0xa37d25, "merge"))
    scalar = {mode: aa.scalar(stock, candidate, mode, region) for mode, region in guards.items()}
    return dict(start=hex(target), slow=hex(fallback), done=hex(done), loop=hex(loop),
                shift=hex(shift), guard_end=hex(shift), order="cheap-first",
                checks=len(copy_guard["comparisons"]), publish_blocks=1, append=hex(pair),
                guards=dict(filter=copy_guard, **guards), scalar=scalar)


def guard_matrix(stock, candidate):
    """Execute the guard on a disjoint layout and on each of the twenty
    overlaps it must reject. A disjoint layout reaches the fast loop; every
    overlap reaches the original loop before any store.

    This is an executable truth table for the machine code, independent of
    the symbolic proof in header_exclusion.prove_guard.
    """
    import struct
    import unicorn as uc
    from .blocks import B, SP, q, Guest

    info = instructions(stock, candidate)
    slow, done = int(info["slow"], 16), int(info["done"], 16)
    n = 9
    table = 0x20EEE4000
    # Data addresses stay below 4 GiB so that a pointer written over a
    # 32-bit descriptor field leaves a zero high dword behind.
    dest, desc = 0x13000000, 0x14000000
    keys, rows, src = 0x10000000, 0x11000000, 0x12000000
    cell = B + 0x47C7538
    layouts = {
        "disjoint": dict(keys=keys, rows=rows, src=src, dest=dest, desc=desc),
        "keys~dest_keys_descriptor": dict(keys=dest + 0x10),
        "keys~dest_rows_descriptor": dict(keys=dest + 0x38),
        "keys~source_descriptor": dict(keys=desc + 0x38),
        "keys~table_cell": dict(keys=cell),
        "keys~dest_rows": dict(keys=rows),
        "keys~source_rows": dict(keys=src),
        "rows~dest_keys_descriptor": dict(rows=dest + 0x10),
        "rows~dest_rows_descriptor": dict(rows=dest + 0x38),
        "rows~source_descriptor": dict(rows=desc + 0x38),
        "rows~table_cell": dict(rows=cell),
        "rows~source_rows": dict(rows=src),
        "source~dest_keys_descriptor": dict(src=dest + 0x10),
        "source~dest_rows_descriptor": dict(src=dest + 0x38),
        "source~source_descriptor": dict(src=desc + 0x40),
        "source~table_cell": dict(src=cell),
        # Partial overlaps of two descriptors keep every other field valid:
        # the source descriptor's pointer lands on a capacity field.
        "source_descriptor~dest_keys_descriptor": dict(desc=dest + 0x10 - 0x38 + 8),
        "source_descriptor~dest_rows_descriptor": dict(desc=dest + 0x38 - 0x38 + 8),
        "source_descriptor~table_cell": dict(desc=cell - 0x38 + 4),
        "dest_keys_descriptor~table_cell": dict(dest=cell - 0x10 + 4),
        "dest_rows_descriptor~table_cell": dict(dest=cell - 0x38 + 4),
    }
    result = {}
    for name, change in layouts.items():
        a = dict(layouts["disjoint"])
        a.update(change)
        dest, desc = a["dest"], a["desc"]
        g = Guest(candidate)
        g.enter = B + ENTRY
        g.exits = [B + slow, B + done]
        g.uc.ctl_set_exits(g.exits)
        g.uc.mem_map(B + 0x47C7000, 4096, uc.UC_PROT_READ)
        mapped = {B + 0x47C7000}
        for lo, hi in ((dest - 0x1000, dest + 0x1000), (desc - 0x1000, desc + 0x1000),
                       (a["keys"] & ~0xFFF, (a["keys"] & ~0xFFF) + 0x2000),
                       (a["rows"] & ~0xFFF, (a["rows"] & ~0xFFF) + 0x2000),
                       (a["src"] & ~0xFFF, (a["src"] & ~0xFFF) + 0x2000)):
            # Map page by page; the table cell page already exists read-only.
            for page in range(lo & ~0xFFF, (hi + 0xFFF) & ~0xFFF, 0x1000):
                if page not in mapped:
                    g.uc.mem_map(page, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
                    mapped.add(page)
        g.uc.mem_write(B + 0x47C7538, q(table))
        # Row data first, then the pointer fields, so that an overlapping
        # layout keeps its pointers readable before the call.
        g.uc.mem_write(a["src"], b"".join(struct.pack("<Qii", 5, 1000 + i, 0) for i in range(n)))
        g.uc.mem_write(dest + 0x10, struct.pack("<QII", a["keys"], n, 0))
        g.uc.mem_write(dest + 0x38, struct.pack("<QII", a["rows"], n, 0))
        g.uc.mem_write(desc + 0x38, q(a["src"]))
        g.uc.mem_write(desc + 0x44, struct.pack("<I", n))
        for i in range(n):
            g.uc.mem_write(table + 176 * (1000 + i) + 156, struct.pack("<I", 1))
        g.uc.mem_write(SP + 0x40, q(dest + 8))
        g.uc.mem_write(SP + 0x38, q(dest + 0x30))
        writes = []
        g.uc.hook_add(uc.UC_HOOK_MEM_WRITE, lambda vm,kind,addr,size,val,data: writes.append(addr))
        try:
            g.run(dict(rsp=SP, rax=table, rbp=dest, r14=desc, r12=n, r15=0xFFFFFFFF, rbx=0, rcx=0))
        except RuntimeError as error:
            raise ValueError(("guard matrix", name, hex(a["keys"]), hex(a["rows"]), hex(a["src"]),
                              hex(a["dest"]), hex(a["desc"]), str(error))) from error
        check(bool(writes) == (name == "disjoint"), ("writes before fallback", name))
        rip = g.uc.reg_read(uc.x86_const.UC_X86_REG_RIP)
        result[name] = "fast" if rip == B + done else "slow" if rip == B + slow else hex(rip - B)
    expected = {name: ("fast" if name == "disjoint" else "slow") for name in layouts}
    check(result == expected, ("guard matrix", result))
    return dict(cases=len(result), accepted=["disjoint"], rejected=sorted(
        k for k, v in result.items() if v == "slow"), result=result)
