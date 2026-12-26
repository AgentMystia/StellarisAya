"""Follow the final image's unwind index and actual branches, including the C++ leaf."""

import bisect
import io

import patcher

from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86_const import X86_OP_IMM, X86_REG_RSP
from elftools.dwarf.callframe import CallFrameInfo, FDE

if __package__:
    from . import effects
else:
    import effects


def walk(dis, code, frame, state, base_rule, exits, stores):
    start = frame["initial_location"]
    limit = start + frame["address_range"]
    # Map the actual callee-saved pushes emitted for the C++ leaf.
    dwarf = {"rbx":3, "rbp":6, "r12":12, "r13":13, "r14":14, "r15":15}
    pending = [(start, (), ())]
    visited = {}
    taken = set()
    while pending:
        pc, pushes, popped = pending.pop()
        if pc in exits:
            assert not pushes and not popped
            taken.add(pc)
            continue
        assert start <= pc < limit, (hex(start), hex(pc))
        if pc in visited:
            assert visited[pc] == (pushes,popped)
            continue
        visited[pc] = pushes,popped
        depth, saved = state(frame, pc)
        assert depth == base_rule[0] + 8 * len(pushes)
        expected = dict(base_rule[1])
        for i, reg in enumerate(pushes):
            expected[reg] = -base_rule[0] - 8 * (i + 1)
        # GCC keeps the leaf's two OFFSET rules until after the RET. A
        # POP restores the register without erasing its old slot. Require
        # any residual rules to refer to those very bytes in the red zone.
        for reg,offset in popped:
            if reg in saved:
                assert -128 <= depth + offset < 0
                expected[reg] = offset
        assert saved == expected, (hex(pc),saved,expected)
        at = pc - start
        ins = next(dis.disasm(code[at:at + 15], pc, count=1))
        if popped:
            assert ins.mnemonic in ("pop","ret"), (hex(pc),"red zone may have changed")
        stores.append(effects.store(ins,leaf=not exits))
        assert not ins.group(CS_GRP_CALL)
        if ins.group(CS_GRP_RET):
            assert not exits and not pushes
            taken.add(None)
            continue
        if ins.mnemonic == "push":
            assert not exits
            pushes += (dwarf[ins.op_str],)
        elif ins.mnemonic == "pop":
            assert pushes[-1] == dwarf[ins.op_str]
            popped += ((pushes[-1],-depth),)
            pushes = pushes[:-1]
        else:
            assert X86_REG_RSP not in ins.regs_access()[1]
        if ins.group(CS_GRP_JUMP):
            assert ins.operands[0].type == X86_OP_IMM
            pending.append((ins.operands[0].imm, pushes, popped))
        if ins.mnemonic != "jmp":
            pending.append((pc + ins.size, pushes, popped))
    assert taken == (exits or {None})
    return len(visited)


def verify(dis, original, elf, actual, sites, unwind, old, new, *, strict=False, ordered=False, v11=False):
    # Read from the completed game ELF. The linker intermediate is not used.
    sec = elf.get_section_by_name(".eh_frame.sre")
    meta = sec["sh_addr"]
    hdr = elf.get_section_by_name(".eh_frame_hdr")
    assert meta + sec.data_size == hdr["sh_addr"]
    info = CallFrameInfo(io.BytesIO(sec.data()), sec.data_size, meta,
                         elf.get_dwarf_info().structs, for_eh_frame=True)
    addr, stock = unwind._info(original)
    extra = dict(new[len(old):])
    assert len(extra) == len(new) - len(old)
    ranges = [elf.get_section_by_name(s) for s in (".text.sre", ".text.aya")]
    total = 0
    writes = 0
    for name, (_, begin, end, yes, no) in sites.items():
        inline = list(dis.disasm(actual[begin:end],begin))
        assert sum(i.size for i in inline)==end-begin
        stores = [effects.store(i,call_site=name=="rarity") for i in inline]
        if name == "extract":
            writes += effects.verify(name,stores)
            continue
        if name == "rarity":
            branch, = [ins for ins in inline if ins.group(CS_GRP_CALL)]
            rule = 8, {16: -8}
            exits = set()
        else:
            branch = inline[0]
            assert branch.mnemonic == "jmp"
            _, at = old[bisect.bisect_right(old, (begin, 1 << 40)) - 1]
            rule = unwind._state(stock._parse_entry_at(at - addr), begin)
            exits = {yes, no}
            if strict and name == "combine" and v11 not in patcher.PRECISE_BUILDS:
                # Direct misses bypass exactly one unconditional jump. The
                # receiving FDE is checked separately under the same rule.
                assert no == sites["merge_append"][1] == 0xA37D20
                jump = next(dis.disasm(actual[no:no+5],no))
                assert jump.mnemonic == "jmp" and jump.operands[0].type == X86_OP_IMM
                target = jump.operands[0].imm
                assert target in extra
                assert rule == unwind._state(stock._parse_entry_at(at-addr),no)
                exits = {yes,target}
        assert branch.operands[0].type == X86_OP_IMM
        dest = branch.operands[0].imm
        fde = info._parse_entry_at(extra.pop(dest) - meta)
        assert isinstance(fde, FDE) and fde["initial_location"] == dest
        size = fde["address_range"]
        region, = [s for s in ranges if s and s["sh_addr"] <= dest
                   and dest + size <= s["sh_addr"] + s.data_size]
        start = dest - region["sh_addr"]
        assert size and region["sh_flags"] == 6
        assert region["sh_offset"] == region["sh_addr"]
        total += walk(dis, region.data()[start:start + size], fde, unwind._state, rule, exits,stores)
        writes += effects.verify(name,stores,strict=strict,ordered=ordered,v11=v11,
                                 native_snapshot="extract" not in sites)
    assert not extra
    print("checked stack rules at", total, "reachable instructions in the final ELF")
    print("checked",writes,"explicit store instructions across",len(sites),"sites")
