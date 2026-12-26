"""Page-guarded read-ahead in the 0x360d570 window-update loop.

The stock loop loads the row pointer at r15+r13 (0x360da39), tests the byte
at +8 and skips the row when it is nonzero; it then tests the byte at +9 and
skips the row when it is zero; otherwise 0x360da49 updates the row. The
candidate repeats those two stock compares and their branches first, so a
fault on the current row happens at the stock address with the stock
registers and flags. Only on a skipped row does it read the slot
PREFETCH_ROWS rows ahead, and only when that slot is inside the declared byte
end rbp and on the same 4 KiB page as the slot just read; it then issues two
PREFETCHT0 hints and re-enters the stock loop head at 0x360da30. The read
cannot fault where the stock loop would not: the page of the slot just read
is readable as a whole, and the hints never fault. The stock loop head
replaces rdx, rcx and the flags before any of them is read, so the scratch
and flag changes are unobservable; r13 and every other register are kept.
"""
from __future__ import annotations

import io
import json
import random
import struct
import sys
from pathlib import Path

import unicorn as U
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_R13, X86_REG_RDX
from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, V17, build, unwind
from . import blocks, contracts

SITE = build.UI_PREFETCH["update_prefetch"]
LOAD, CONTINUE, LOOP_TOP, LOOP_END, FIRST_CALL = 0x360DA39, 0x360DA49, 0x360DA30, 0x360DA8A, 0x360DA54
SCRATCH = "rdx rcx"
EVERY = " ".join(blocks.REG)
# The faulting instruction and the exits live in the fast page, so rip is
# compared through the stop address; every other register must agree.
AT_FAULT = " ".join(k for k in blocks.REG if k != "rip")
LIVE = " ".join(k for k in blocks.REG if k not in ("rdx", "rcx", "eflags", "rip"))
HOLE = 0x300000000  # readable pages [HOLE-0x2000, HOLE+0x1000) and [HOLE+0x2000, ...)
RX_TAIL_END = 0x3830000
STOCK_SITE = bytes.fromhex("4b8b1c2f807b080075ed807b090074e7")
DIS = Cs(CS_ARCH_X86, CS_MODE_64)
DIS.detail = True


def decode(new):
    """Read the shipped site and fast page and bind them to the design."""
    _, a, b, hit, miss = SITE
    assert (a, b, hit, miss) == (LOAD, CONTINUE, LOOP_TOP, CONTINUE)
    first = next(DIS.disasm(new[a : a + 8], a))
    assert first.mnemonic == "jmp" and first.operands[0].type == X86_OP_IMM
    entry = first.operands[0].imm
    assert new[a + first.size : b] == b"\x90" * (b - a - first.size)
    code = list(DIS.disasm(new[entry : entry + 0x50], entry))
    c = code
    assert (c[0].mnemonic, c[0].op_str) == ("mov", "rbx, qword ptr [r15 + r13]")
    assert (c[1].mnemonic, c[1].op_str) == ("cmp", "byte ptr [rbx + 8], 0")
    assert c[2].mnemonic == "jne" and c[2].operands[0].imm == c[6].address
    assert (c[3].mnemonic, c[3].op_str) == ("cmp", "byte ptr [rbx + 9], 0")
    assert c[4].mnemonic == "je" and c[4].operands[0].imm == c[6].address
    assert c[5].mnemonic == "jmp" and c[5].operands[0].imm == CONTINUE
    mem = c[6].operands[1]
    assert (c[6].mnemonic, c[6].operands[0].reg, mem.type) == ("lea", X86_REG_RDX, X86_OP_MEM)
    assert mem.mem.base == X86_REG_R13 and mem.mem.index == 0
    ahead = mem.mem.disp
    assert 8 <= ahead <= 4088 and ahead % 8 == 0
    rows = ahead // 8 - 1
    assert (c[7].mnemonic, c[7].op_str) == ("cmp", "rdx, rbp")
    assert c[8].mnemonic == "jae" and c[8].operands[0].imm == c[17].address
    assert (c[9].mnemonic, c[9].op_str) == ("lea", "rcx, [r15 + r13]")
    assert (c[10].mnemonic, c[10].op_str) == ("mov", "rdx, rcx")
    assert (c[11].mnemonic, c[11].op_str) == ("and", "rdx, 0xfff")
    assert c[12].mnemonic == "cmp" and c[12].operands[0].reg == X86_REG_RDX
    assert c[12].operands[1].type == X86_OP_IMM and c[12].operands[1].imm == 4096 - ahead
    assert c[13].mnemonic == "jae" and c[13].operands[0].imm == c[17].address
    assert (c[14].mnemonic, c[14].operands[0].reg) == ("mov", X86_REG_RDX)
    assert c[14].operands[1].type == X86_OP_MEM and c[14].operands[1].mem.disp == ahead
    assert [(i.mnemonic, i.op_str) for i in c[15:17]] == [
        ("prefetcht0", "byte ptr [rdx]"), ("prefetcht0", "byte ptr [rdx + 8]")]
    assert c[17].mnemonic == "jmp" and c[17].operands[0].imm == LOOP_TOP
    assert c[18].address == c[17].address + c[17].size
    return dict(entry=entry, rows=rows, ahead=ahead, page_limit=4096 - ahead,
                bytes=new[entry : c[18].address].hex(),
                guards=dict(load=c[0].address, first=c[1].address, second=c[4].address,
                            bound=c[8].address, page=c[13].address, slot=c[14].address,
                            rejoin=c[17].address))


def expected_ahead(base, index, count, rows):
    """The byte offset of the read-ahead slot, or None when a guard stops it."""
    offset = 8 * (index + rows + 1)
    if offset >= 8 * count:
        return None
    if ((base + 8 * index) & 0xFFF) + 8 * (rows + 1) >= 4096:
        return None
    return offset


class Rig:
    """Two guests sharing the same heap picture and a read/fault trace."""

    def __init__(self, images, hole=False):
        assert len(images) == 2
        self.g = []
        for data in images:
            g = blocks.Guest(data)
            g.uc.mem_unmap(blocks.END + 0x1000, 0xB000)
            if hole:
                g.uc.mem_map(HOLE - 0x2000, 0x3000, U.UC_PROT_READ)
                g.uc.mem_map(HOLE + 0x2000, 0x1000, U.UC_PROT_READ)
            g.configure("update_prefetch")
            self.g.append(g)
        self.stock, self.trial = self.g
        self.trace = [[], []]
        for g, trace in zip(self.g, self.trace):
            g.uc.hook_add(U.UC_HOOK_MEM_READ, self.read, trace, blocks.HEAP, blocks.END - 1)
            g.uc.hook_add(U.UC_HOOK_MEM_READ, self.read, trace, HOLE - 0x2000, HOLE + 0x3FFF)
            g.uc.hook_add(U.UC_HOOK_MEM_READ_UNMAPPED, self.fault, trace)
            g.uc.hook_add(U.UC_HOOK_MEM_WRITE, self.write, trace)

    @staticmethod
    def read(uc, access, address, size, value, trace):
        trace.append(("r", address, size))

    @staticmethod
    def fault(uc, access, address, size, value, trace):
        trace.append(("!", address, size))

    @staticmethod
    def write(uc, access, address, size, value, trace):
        trace.append(("w", address, size))

    def exits(self, *pcs):
        for g in self.g:
            g.exits = [blocks.B + p for p in pcs]
            g.uc.ctl_set_exits(g.exits)

    def step(self, state):
        """Run both guests; return [(stop|None, fault|None, every reg, trace)]."""
        out = []
        for g, trace in zip(self.g, self.trace):
            trace.clear()
            try:
                stop, fault = g.run(state), None
            except RuntimeError as exc:
                cause = exc.__cause__
                assert isinstance(cause, U.UcError) and cause.errno == U.UC_ERR_READ_UNMAPPED, exc
                assert trace and trace[-1][0] == "!", trace[-2:]
                stop, fault = None, (trace[-1][1], trace[-1][2])
            out.append((stop, fault, {k: g.uc.reg_read(blocks.REG[k]) for k in EVERY.split()}, trace))
        return out


def objects(rig, count):
    """One distinct row object per index, each with a vtable and two flags."""
    base = blocks.HEAP + 0x20000
    for g in rig.g:
        for j in range(count):
            g.uc.mem_write(base + 0x20 * j, blocks.q(blocks.HEAP + 0x400) + bytes((1, 1)))
    return [base + 0x20 * j for j in range(count)]


def same(stock, trial, keys):
    return all(stock[2][k] == trial[2][k] for k in keys)


def exit_vectors(images, rows, count, seed):
    """One step from the site: every exit and fault agrees with the stock."""
    rig = Rig(images)
    rng = random.Random(seed)
    objs = objects(rig, 1)
    fires = skips = continues = faults = 0
    for i in range(count):
        remain = rng.randrange(1, 600)
        index = rng.randrange(0, remain)
        base = blocks.END - 8 * remain - 8 * rng.randrange(0, 64)
        flags = (rng.choice((0, 1, 0x7F, 0x80)), rng.choice((0, 1)))
        pointer = rng.choice((objs[0], 0, rng.getrandbits(64) | 1, blocks.END - 0x10))
        cells = bytearray(rng.randbytes(8 * remain))
        cells[8 * index : 8 * index + 8] = blocks.q(pointer)
        state = blocks.registers(rng)
        state.update(r15=base, r13=8 * index, rbp=8 * remain)
        for g in rig.g:
            g.uc.mem_write(base, bytes(cells))
            g.uc.mem_write(objs[0] + 8, bytes(flags))
            if pointer == blocks.END - 0x10:
                g.uc.mem_write(pointer + 8, bytes(flags))
        stock, trial = rig.step(state)
        if stock[1] is not None:
            # Both stock compares fault at the stock address before any
            # scratch is touched: the complete architectural state agrees.
            assert stock[0] is None and trial[1] == stock[1] and trial[0] is None, (i, stock[:2], trial[:2])
            assert same(stock, trial, AT_FAULT.split()), (i, {k: (stock[2][k], trial[2][k]) for k in AT_FAULT.split() if stock[2][k] != trial[2][k]})
            assert stock[3] == trial[3], (i, stock[3], trial[3])
            faults += 1
            continue
        want = expected_ahead(base, index, remain, rows)
        stock_reads = [("r", base + 8 * index, 8), ("r", pointer + 8, 1)]
        if flags[0] == 0:
            stock_reads.append(("r", pointer + 9, 1))
        assert stock[3] == stock_reads, (i, stock[3], stock_reads)
        if stock[0] == CONTINUE:
            # Nothing beyond the two stock compares has run: every register
            # and the whole read sequence are the stock ones.
            assert flags[0] == 0 and flags[1] != 0, flags
            assert trial[0] == CONTINUE and trial[2] == stock[2] and trial[3] == stock[3], (i, flags)
            continues += 1
            continue
        assert stock[0] == LOOP_TOP and trial[0] == LOOP_TOP, (i, stock[:2], trial[:2])
        assert same(stock, trial, LIVE.split()), (i, flags, {k: (stock[2][k], trial[2][k]) for k in LIVE.split() if stock[2][k] != trial[2][k]})
        if want is not None:
            fires += 1
        else:
            skips += 1
        assert trial[3] == stock_reads + ([("r", base + want, 8)] if want is not None else []), (i, trial[3])
    assert fires and skips and continues and faults
    return dict(cases=count, fires=fires, skipped_without_read=skips, continues=continues, faults=faults)


def whole_loop(images, rows, count, seed):
    """Many stock iterations: the loop end and the first update agree."""
    rig = Rig(images)
    rig.exits(LOOP_END, FIRST_CALL)
    rng = random.Random(seed)
    objs = objects(rig, 700)
    ends = calls = 0
    for i in range(count):
        remain = rng.randrange(1, 700)
        index = rng.randrange(0, remain)
        base = blocks.END - 8 * remain - 8 * rng.randrange(0, 300)
        zero = rng.choice((None, rng.randrange(index, remain), index))
        flags = [(rng.choice((1, 1, 1, 0x80, 0x7F)), rng.choice((0, 1, 1))) for _ in range(remain)]
        if zero is not None:
            flags[zero] = (0, 1)
        cells = b"".join(blocks.q(objs[j]) for j in range(remain))
        state = blocks.registers(rng)
        state.update(r15=base, r13=8 * index, rbp=8 * remain)
        for g in rig.g:
            g.uc.mem_write(base, cells)
            for j, pair in enumerate(flags):
                g.uc.mem_write(objs[j] + 8, bytes(pair))
        stock, trial = rig.step(state)
        assert stock[0] == trial[0] and stock[1] is None and trial[1] is None, (i, zero, stock[:2], trial[:2])
        plain, full = [], []
        for j in range(index, remain):
            f8, f9 = flags[j]
            row = [("r", base + 8 * j, 8), ("r", objs[j] + 8, 1)]
            if f8 == 0:
                row.append(("r", objs[j] + 9, 1))
            if f8 == 0 and f9 != 0:
                # The stock code reads the vtable and stops before the call.
                plain += row + [("r", objs[j], 8)]
                full += row + [("r", objs[j], 8)]
                break
            want = expected_ahead(base, j, remain, rows)
            plain += row
            full += row + ([("r", base + want, 8)] if want is not None else [])
        assert stock[3] == plain and trial[3] == full, (i, trial[3][:8], full[:8])
        # Earlier skipped rows may have run the read-ahead, so rdx, rcx and
        # the flags are only known equal when no row preceded the stop.
        assert same(stock, trial, LIVE.split()), i
        if stock[0] == FIRST_CALL and index == (zero if zero is not None else index):
            assert stock[2] == trial[2], i
        ends += stock[0] == LOOP_END
        calls += stock[0] == FIRST_CALL
    assert ends and calls
    return dict(cases=count, loop_ends=ends, first_calls=calls)


def boundary(images, rows, hole=False):
    """A declared array longer than its readable prefix never faults early."""
    rig = Rig(images, hole=hole)
    limit = HOLE + 0x1000 if hole else blocks.END
    objs = objects(rig, 1)
    for g in rig.g:
        g.uc.mem_write(objs[0] + 8, b"\x01\x01")
    checked = fires = 0
    for count in sorted({17, 18, 40, rows + 2, rows + 3, 3 * rows, 600}):
        for readable in sorted({1, 2, rows // 2, rows, rows + 1, rows + 2, count - 1, count}):
            if not 1 <= readable <= count:
                continue
            base = limit - 8 * readable
            state = dict(r15=base, r13=0, rbp=8 * count, rsp=blocks.SP)
            for g in rig.g:
                g.uc.mem_write(base, blocks.q(objs[0]) * readable)
            stock, trial = rig.step(state)
            assert stock[:2] == trial[:2] == (LOOP_TOP, None), (count, readable, stock[:2], trial[:2])
            assert same(stock, trial, LIVE.split()), (count, readable)
            want = expected_ahead(base, 0, count, rows)
            stock_reads = [("r", base, 8), ("r", objs[0] + 8, 1)]
            assert stock[3] == stock_reads, (count, readable, stock[3])
            assert trial[3] == stock_reads + ([("r", base + want, 8)] if want is not None else []), (count, readable, trial[3])
            assert want is None or base + want < limit, (count, readable, want)
            fires += want is not None
            checked += 1
    rig.exits(LOOP_END, FIRST_CALL)
    faults = 0
    for count in (rows + 2, 3 * rows, 600):
        for readable in (1, 2, rows, rows + 1, rows + 2, count - 1):
            if not 1 <= readable < count:
                continue
            base = limit - 8 * readable
            state = dict(r15=base, r13=0, rbp=8 * count, rsp=blocks.SP)
            for g in rig.g:
                g.uc.mem_write(base, blocks.q(objs[0]) * readable)
            stock, trial = rig.step(state)
            assert stock[0] is None and stock[1] == (limit, 8), (count, readable, stock[:2])
            # Earlier skipped rows may have dirtied rdx, rcx and the flags;
            # every other register at the fault is the stock one.
            assert trial[:2] == stock[:2], (count, readable, stock[:2], trial[:2])
            assert same(trial, stock, LIVE.split()), (count, readable,
                {k: (stock[2][k], trial[2][k]) for k in LIVE.split() if stock[2][k] != trial[2][k]})
            # Every readable row is skipped in order, then the first
            # unreadable slot faults; only guarded read-aheads are added.
            stock_reads, full = [], []
            for j in range(readable):
                ahead = expected_ahead(base, j, count, rows)
                row = [("r", base + 8 * j, 8), ("r", objs[0] + 8, 1)]
                stock_reads += row
                # The read-ahead follows the stock compare of the same row.
                full += row + ([("r", base + ahead, 8)] if ahead is not None else [])
            stock_reads.append(("!", limit, 8))
            full.append(("!", limit, 8))
            for a, b in ((stock[3], stock_reads), (trial[3], full)):
                k = next((n for n, (x, y) in enumerate(zip(a, b)) if x != y), None)
                assert a == b, (count, readable, k, a[max(0, k - 2):k + 3], b[max(0, k - 2):k + 3], len(a), len(b))
            assert all(t[1] + t[2] <= limit for t in trial[3] if t[0] == "r"), trial[3][-3:]
            faults += 1
    return dict(single_steps=checked, fires=fires, whole_loop_faults=faults)


def interior(images, rows):
    """A short declared array inside a long readable run: no read past rbp."""
    rig = Rig(images)
    objs = objects(rig, 1)
    for g in rig.g:
        g.uc.mem_write(objs[0] + 8, b"\x01\x01")
    checked = fires = 0
    for count in (1, 2, rows, rows + 1, rows + 2, 40):
        for pad in (0, 1, 8, 64, 300, 512):
            base = blocks.END - 8 * (count + pad)
            state = dict(r15=base, r13=0, rbp=8 * count, rsp=blocks.SP)
            for g in rig.g:
                g.uc.mem_write(base, blocks.q(objs[0]) * (count + pad))
            stock, trial = rig.step(state)
            assert stock[:2] == trial[:2] == (LOOP_TOP, None), (count, pad, stock[:2], trial[:2])
            assert same(stock, trial, LIVE.split()), (count, pad)
            want = expected_ahead(base, 0, count, rows)
            reads = [("r", base, 8), ("r", objs[0] + 8, 1)]
            assert stock[3] == reads, (count, pad, stock[3])
            assert trial[3] == reads + ([("r", base + want, 8)] if want is not None else []), (count, pad, trial[3])
            fires += want is not None
            checked += 1
    assert checked and fires and fires < checked
    return dict(cases=checked, fires=fires)


def scratch(images):
    """From the loop head, nothing reads rdx, rcx or the flags before writing."""
    out = []
    for data in images:
        states = contracts.inspect(DIS, data, LOOP_TOP, SCRATCH, "update_prefetch", flags=True)
        assert states > 0
        out.append(states)
    return out


def layout(stock, prior, new):
    """Only the sixteen site bytes and the appended pages differ from v17.

    The ELF header's section table offset, three program header sizes and the
    appended fast page and unwind frame grow; every original code and data
    byte up to the RX tail is unchanged.
    """
    a, b = SITE[1], SITE[2]
    assert (a, b, len(STOCK_SITE)) == (LOAD, CONTINUE, 16)
    assert prior[a:b] == stock[a:b] == STOCK_SITE
    phoff, phentsize, phnum = (struct.unpack_from("<Q", prior, 32)[0],
                               struct.unpack_from("<H", prior, 54)[0],
                               struct.unpack_from("<H", prior, 56)[0])
    table = range(phoff, phoff + phentsize * phnum)
    changed = [i for i in range(RX_TAIL_END) if i not in table and prior[i] != new[i]]
    assert changed == [0x28] + list(range(a, b)), changed[:8]
    old, fresh = (ELFFile(io.BytesIO(d)) for d in (prior, new))
    fast_old, fast_new = (x.get_section_by_name(".text.aya").data() for x in (old, fresh))
    frame_old, frame_new = (x.get_section_by_name(".eh_frame.sre").data() for x in (old, fresh))
    assert fast_new.startswith(fast_old)
    grew_fast, grew_frame = len(fast_new) - len(fast_old), len(frame_new) - len(frame_old)
    assert 0 < grew_fast < 256 and 0 < grew_frame < 64
    assert old.get_section_by_name(".text.sre").data() == fresh.get_section_by_name(".text.sre").data()
    keys = lambda e: [(s.name, s["sh_addr"], s["sh_size"]) for s in e.iter_sections()]
    stable = (".text.aya", ".eh_frame.sre", ".eh_frame_hdr", ".shstrtab")
    assert [n for n in keys(old) if n[0] not in stable] == [n for n in keys(fresh) if n[0] not in stable]
    shifts = 0
    for before, after in zip(old.iter_segments(), fresh.iter_segments()):
        fields = ("p_type", "p_flags", "p_align")
        assert all(before[k] == after[k] for k in fields), before["p_type"]
        assert after["p_paddr"] == after["p_vaddr"]
        if (before["p_offset"], before["p_vaddr"], before["p_filesz"], before["p_memsz"]) == \
           (after["p_offset"], after["p_vaddr"], after["p_filesz"], after["p_memsz"]):
            continue
        va = before["p_vaddr"]
        if va == 0x5910000:
            assert after["p_filesz"] - before["p_filesz"] == grew_fast
        elif va == 0x57D0000:
            # One more FDE body plus one more binary search table entry.
            assert after["p_filesz"] - before["p_filesz"] == grew_frame + 8
        elif before["p_type"] == "PT_GNU_EH_FRAME":
            assert after["p_offset"] - before["p_offset"] == grew_frame
            assert after["p_vaddr"] - before["p_vaddr"] == grew_frame
            assert after["p_filesz"] - before["p_filesz"] == 8
        else:
            raise AssertionError(("unexpected segment change", va))
        shifts += 1
    assert shifts == 3
    return dict(site=hex(a), fast_added=grew_fast, frame_added=grew_frame)


def frames(stock, prior, new):
    """The one new FDE describes the fast page with the stock CFA state."""
    from elftools.dwarf.callframe import CallFrameInfo
    def cfi(elf, name):
        sec = elf.get_section_by_name(name)
        return CallFrameInfo(io.BytesIO(sec.data()), sec.data_size, sec["sh_addr"],
                             elf.get_dwarf_info().structs, for_eh_frame=True)
    def fdes(info):
        return {e.header["initial_location"]: e for e in info.get_entries()
                if isinstance(e, FDE)}
    stock_fde = next(e for e in fdes(cfi(ELFFile(io.BytesIO(stock)), ".eh_frame")).values()
                     if e.header["initial_location"] <= LOAD
                     < e.header["initial_location"] + e.header["address_range"])
    want = unwind._state(stock_fde, LOAD)
    tables = []
    for data in (prior, new):
        elf = ELFFile(io.BytesIO(data))
        tables.append((fdes(cfi(elf, ".eh_frame.sre")), unwind.index(elf)))
    (old_fdes, old_index), (new_fdes, new_index) = tables
    assert set(old_fdes) <= set(new_fdes) and len(new_fdes) == len(old_fdes) + 1
    for pc, fde in old_fdes.items():
        assert fde.header["address_range"] == new_fdes[pc].header["address_range"]
        assert unwind._state(fde, pc) == unwind._state(new_fdes[pc], pc)
    (entry,), = [set(new_fdes) - set(old_fdes)]
    page = decode(new)
    assert entry == page["entry"]
    assert entry < entry + new_fdes[entry].header["address_range"] <= entry + 0x60
    assert unwind._state(new_fdes[entry], entry) == want
    # The search table keeps every stock PC in order and gains the page.
    assert [x[0] for x in old_index] == [x[0] for x in new_index if x[0] != entry]
    assert new_index == sorted(new_index) and [x[0] for x in new_index].count(entry) == 1
    sec = ELFFile(io.BytesIO(new)).get_section_by_name(".eh_frame.sre")
    (fde,) = [y for x, y in new_index if x == entry]
    assert sec["sh_addr"] <= fde < sec["sh_addr"] + sec["sh_size"], (hex(entry), hex(fde))
    return dict(entry=hex(entry), fde=hex(fde), cfa=want[0], index=len(new_index))


def negatives(stock, new, rows):
    """Each guard, both branches, the load and the width are load-bearing."""
    g = decode(new)["guards"]
    def patched(where, payload):
        image = bytearray(new)
        image[where : where + len(payload)] = payload
        return bytes(image)
    def rejects(fn):
        try:
            fn()
        except (AssertionError, RuntimeError):
            return True
        raise AssertionError("a broken candidate was accepted")
    cases = {}
    # Page guard removed: the unreadable next page is read.
    cases["page_guard"] = rejects(lambda: boundary((stock, patched(g["page"], b"\x90\x90")), rows))
    # Bound guard removed: a same-page slot past the declared end is read.
    cases["bound_guard"] = rejects(lambda: interior((stock, patched(g["bound"], b"\x90\x90")), rows))
    # Second stock branch inverted: the +9 test takes the other edge.
    cases["second_branch"] = rejects(lambda: exit_vectors((stock, patched(g["second"], b"\x75")), rows, 64, 7))
    # First stock compare replaced: the +8 decision no longer uses the byte.
    cases["first_compare"] = rejects(lambda: exit_vectors((stock, patched(g["first"], b"\x31\xc0\x90\x90")), rows, 64, 11))
    # Live row pointer replaced: the stock compares read elsewhere.
    cases["load"] = rejects(lambda: exit_vectors((stock, patched(g["load"], b"\x48\x89\xfb\x90")), rows, 64, 13))
    # Skipped rows rejoin the update path instead of the loop head.
    cases["rejoin"] = rejects(lambda: exit_vectors(
        (stock, patched(g["rejoin"], b"\xe9" + struct.pack("<i", CONTINUE - (g["rejoin"] + 5)))), rows, 64, 19))
    # Narrower read-ahead: the contract names an eight-byte slot read.
    slot = next(DIS.disasm(new[g["slot"] : g["slot"] + 8], g["slot"]))
    cases["slot_width"] = rejects(lambda: exit_vectors(
        (stock, patched(g["slot"], b"\x90" + new[g["slot"] + 1 : g["slot"] + slot.size])), rows, 64, 17))
    assert len(cases) == 7
    return cases


def verify(stock, prior, new, rows):
    """Use the original image as the oracle and report the shipped design."""
    if not __debug__:
        raise RuntimeError("Assertions are required")
    assert build.digest(stock) == ORIGINAL and build.digest(prior) == V17
    assert build.digest(new) not in (ORIGINAL, V17)
    shipped = decode(new)
    assert shipped["rows"] == rows, (shipped["rows"], rows)
    images = (stock, new)
    return dict(
        stock=ORIGINAL,
        prior=V17,
        candidate=build.digest(new),
        rows=rows,
        fast=shipped,
        layout=layout(stock, prior, new),
        frames=frames(stock, prior, new),
        exit_vectors=exit_vectors(images, rows, 384, 27144646),
        whole_loop=whole_loop(images, rows, 192, 27144647),
        boundary=boundary(images, rows),
        boundary_hole=boundary(images, rows, hole=True),
        interior=interior(images, rows),
        scratch=scratch(images),
        negatives=negatives(stock, new, rows),
        scope=__doc__.strip(),
    )


if __name__ == "__main__":
    rows = int(sys.argv[1])
    report = verify(*(Path(f).read_bytes() for f in sys.argv[2:5]), rows)
    print(json.dumps(report, indent=2, default=str))
