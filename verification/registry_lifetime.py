"""Read the build 27144646 static-modifier database bindings and replay its row lifetime.

The observations concern real instructions on a synthetic database. The allocator
is modeled with deliberate address reuse. They do not assert that a reload can
interrupt a running UI lookup, or that a particular mod contains these names.
"""
from collections import Counter
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import struct

from capstone.x86_const import X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
import unicorn as U

from patcher import ORIGINAL
from .blocks import B, REG, SP, q
from .call_equivalence import dis
from .observer_flow import block
from .trigger_flow import check, decode

DATABASE, NULL_SLOT = 0x4AC4F28, 0x4AC2F70
DB_VT, VT, NV = 0x4561C00, 0x4561AF0, 0x44F3270
PREFIX = 0x389804C
LOOKUP, INLINE, SELECTED = 0xE1B8B0, 0x10761A5, 0x1076247
DISABLE, ENABLE, REMOVE, APPEND = 0x118EA40, 0x118EA50, 0x118E930, 0x118EF80
KEY, OTHER = b"space_critter_rarity_x", b"space_critter_rarity_y"
IMPORTS = {0x8016F0: "strlen", 0x801EB0: "memcpy", 0x8023E0: "bcmp",
           0x802A80: "free", 0x802A60: "calloc", 0x801660: "_ZdaPv"}
SLOTS = {DB_VT-24: 0x468, DB_VT+16: 0x118D3D0, DB_VT+40: REMOVE, DB_VT+48: DISABLE,
         DB_VT+56: ENABLE, DB_VT+64: 0x118E130, DB_VT+72: 0x118EBA0,
         VT: 0xA58630, VT+16: 0x118E730, NV+16: 0xA34FE0,
         0x44EFF60: 0xA1F610, 0x44F1440: 0xA284E0, 0x44E9A78: 0x973770, 0x479C630: 0x354DC50}


def rip(raw, pc, mnemonic, target):
    i = decode(dis, raw, pc)
    check(i.mnemonic == mnemonic and any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP
          and not o.mem.index and pc+i.size+o.mem.disp == target for o in i.operands),
          "unexpected RIP target", hex(pc))


def bindings(raw):
    elf = ELFFile(BytesIO(raw))
    rel = {}
    for name in (".rela.dyn", ".rela.plt"):
        for p, k, a in struct.iter_unpack("<QQq", elf.get_section_by_name(name).data()):
            if p in SLOTS or p == DB_VT-8 or p == 0x4561FF8:
                check(k == 8 and p not in rel, "nonlocal slot", hex(p))
                rel[p] = a
            elif k >> 32:
                rel[p] = k
    for p, fn in SLOTS.items():
        check(struct.unpack_from("<Q", raw, p-4096)[0] == fn, "table word", hex(p))
        if p != DB_VT-24:
            check(rel[p] == fn, "unexpected relocation", hex(p))
    check(rel[DB_VT-8] == 0x4561FF0 and raw.startswith(b"23CStaticModifierDatabase\0", rel[0x4561FF8]),
          "database RTTI")
    sym = elf.get_section_by_name(".dynsym")
    for pc, name in IMPORTS.items():
        i = decode(dis, raw, pc)
        k = rel[pc+i.size+i.disp]
        check(i.mnemonic == "jmp" and i.operands[0].mem.base == X86_REG_RIP
              and k & 0xffffffff in (6, 7) and sym.get_symbol(k >> 32).name == name,
              "unexpected import", name)


def fixed_names(raw):
    """Decode the immediate name-to-slot bindings in virtual method +0x10."""
    code = list(dis.disasm(raw[0x118D3D0:0x118E130], 0x118D3D0))
    names = {}
    for n, i in enumerate(code):
        if (i.mnemonic, i.op_str) != ("call", "0x118d1b0"):
            continue
        dest, source, receiver = code[n-3:n]
        check(dest.mnemonic == "lea" and dest.op_str.startswith("rsi, [rbx + ") and
              source.mnemonic == "lea" and source.op_str.startswith("rdx, [rip + ") and
              receiver.mnemonic == "mov" and receiver.op_str == "rdi, rbx",
              "unexpected binding arguments", hex(i.address))
        at = source.address+source.size+source.disp
        names[dest.disp] = raw[at:raw.index(b"\0", at, at+256)]
    check(set(names) == set(range(0x70, 0x468, 8)) and len(set(names.values())) == 127,
          "fixed binding coverage")
    check(not any(x.startswith(raw[PREFIX:PREFIX+21]) for x in names.values()), "rarity slot")
    return len(names)


def references(raw):
    """Inventory selected x86 RIP-relative forms. Not an alias or writer closure."""
    groups = Counter()
    prefix, stores = [], []
    forms = rb"[\x8b\x8d\x89\x3b\x39\x83\x80\xc7\x87][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]"
    for m in re.compile(forms).finditer(raw, 0x800000, 0x382965E):
        addr = m.end()+4 + struct.unpack_from("<i", raw, m.end())[0]
        if addr != PREFIX and not DATABASE-4 <= addr <= DATABASE:
            continue
        pc = m.start() - int(0x40 <= raw[m.start()-1] < 0x50)
        i = decode(dis, raw, pc)
        actual = pc+i.size+i.disp
        if not any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
            continue
        if actual == PREFIX:
            prefix.append(hex(pc))
        elif actual == DATABASE:
            if i.mnemonic == "mov" and i.operands[0].type == X86_OP_MEM:
                stores.append(hex(pc))
                groups["store"] += 1
            else:
                groups[i.mnemonic] += 1
    check(stores == ["0xa8f4e6", "0xa9430a"], "root writes", stores)
    check(prefix == ["0x107618e", "0x1076440", "0x1076547", "0x23560a0", "0x2549f7a"],
          "rarity prefix references", prefix)
    return dict(global_forms=dict(groups), writes=stores, rarity_prefix=prefix)


def structure(raw):
    check(sha256(raw).hexdigest() == ORIGINAL, "Linux 4.6.2 stock ELF required")
    bindings(raw)
    for pc, target in ((0xA004D2, 0xA942B0), (0xA004E0, 0xA942C0), (0xA004EE, 0xA8F4B0),
                       (0x118CDC8, DB_VT), (0x118E5D5, 0x4AC4F30)):
        rip(raw, pc, "lea", target)
    for pc in (0xA942B0, 0xA942C1, 0xA942EF, 0xA9430A, 0xA8F4E6,
               INLINE, 0x107645F, 0x1076566, 0x23560B3, 0x2549F91):
        rip(raw, pc, "mov", DATABASE)
    for pc in (0xE1B940, 0x1076240, 0x118D28D):
        rip(raw, pc, "mov", NULL_SLOT)
    check(raw.startswith(b"space_critter_rarity_\0", PREFIX), "prefix")
    block(raw, 0xA942DB, "call 0xa94330", "add rbx, 0x468", "mov rdi, rbx", "call 0xb31bc0",
          "mov rdi, qword ptr [rip + 0x4030c32]", "call 0x802a80", "mov edi, 1",
          "mov esi, 0x4d0", "call 0x802a60", "mov qword ptr [rip + 0x4030c17], rax",
          "mov rdi, rax", "call 0x118cd60")
    block(raw, 0xA94370, "mov rax, qword ptr [r12 + 0x40]", "mov r13, qword ptr [rax + rbx*8]",
          "mov rax, qword ptr [r13]", "mov rdi, r13", "call qword ptr [rax]",
          "mov rdi, r13", "call 0x802a80")
    block(raw, 0x118E5DC, "mov qword ptr [rbx + 0x50], rax", "mov qword ptr [rbx + 0x58], 0",
          "mov byte ptr [rbx + 0x60], 0", "mov dword ptr [rbx + 0x64], 0x3f666666")
    block(raw, 0x118EC65, "mov rax, qword ptr [rbx]", "mov rdi, rbx", "call qword ptr [rax]",
          "mov edx, 0x230", "mov rdi, rbx", "xor esi, esi", "call 0x8002b0", "mov rdi, r14",
          "call 0x3555830", "movzx r8d, r12b", "mov rdi, rbx", "mov esi, r13d",
          "mov rdx, r15", "mov rcx, rax", "call 0x118b260")
    for pc in (0x118F839, 0x118FA8C):
        block(raw, pc, "call qword ptr [rax + 0x48]")
    for pc in (0x118E405, 0x118E49C, 0x118F7FF, 0x118FA5C):
        block(raw, pc, "call 0x118ef80")
    for pc in (0x23560BE, 0x2549FA0):
        block(raw, pc, "call 0xe1b8b0")
    for pc in (0x1076221, 0x10764E1, 0x10765E1, 0xE1B92F, 0x118D261, 0x118E3A9,
               0x118F784, 0x118F9B4):
        block(raw, pc, "call 0x8023e0")
    return dict(fixed_names=fixed_names(raw), **references(raw))


# Only the three ordinary library routines, free, and the string allocator
# are modeled. Short strings in the constructed rows use their native SSO.
DB = 0x202000000
TABLE, ROW, SECOND, NULL, FILTER, QUERY, TEMP = (DB+n*4096 for n in range(1, 8))
END = 0x800000
LIB = {0x8016F0, 0x801EB0, 0x8023E0, 0x802A80, 0x34A1410, 0x34A1470}


class Registry:
    def __init__(self, raw):
        self.vm = u = U.Uc(U.UC_ARCH_X86, U.UC_MODE_64)
        pages = {0x118E000, 0x118F000, 0x118B000, 0x1076000, 0xE1B000, 0x9D7000, 0x34AA000,
                 0xA58000, 0xA1F000, 0xEA1000, 0xA25000, 0xA2B000, 0xA28000, 0x354D000, 0x973000, 0xB6C000,
                 0xA34000, END}
        pages.update(p & -4096 for p in LIB)
        for page in sorted(pages):
            u.mem_map(B+page, 4096, U.UC_PROT_READ | U.UC_PROT_EXEC)
            u.mem_write(B+page, raw[page:page+4096])
        for page in {p & -4096 for p in SLOTS}:
            u.mem_map(B+page, 4096, U.UC_PROT_READ)
        for p, a in SLOTS.items():
            u.mem_write(B+p, q(a if p == DB_VT-24 else a+B))
        for page in (0x4AC4000, 0x4AC2000, 0x47EB000, 0x47E9000, 0x551D000, 0x4ADA000):
            u.mem_map(B+page, 4096)
        u.mem_map(DB, 0x10000)
        u.mem_map(SP & -4096, 4096)
        for addr in LIB:
            u.mem_write(B+addr, b"\xc3")
            u.hook_add(U.UC_HOOK_CODE, self.library, begin=B+addr, end=B+addr)
        u.hook_add(U.UC_HOOK_MEM_READ, self.table_read, begin=TABLE, end=TABLE+31)
        u.mem_write(B+0x551DB08, b"\x01")
        u.mem_write(B+DATABASE, q(DB))
        u.mem_write(B+NULL_SLOT, q(NULL))
        u.mem_write(B+0x47EBA70+0x38+4, b"\xff")
        u.mem_write(B+0x4AC4F30+0x40+4, b"\xff")
        u.mem_write(DB, q(B+DB_VT))
        u.mem_write(DB+0x20, q(B+0x47EBA70))
        u.mem_write(DB+0x50, q(B+0x4AC4F30))
        u.mem_write(DB+0x40, q(TABLE)+struct.pack("<ii", 4, 0))
        u.mem_write(NULL, q(B+NV))
        self.freed, self.buffers, self.reads = [], set(), []

    def table_read(self, u, kind, addr, size, value, unused):
        self.reads.append(((addr-TABLE)//8, size))

    def word(self, addr):
        return int.from_bytes(self.vm.mem_read(addr, 8), "little")

    def library(self, u, pc, size, unused):
        pc -= B
        x, y, n = [u.reg_read(REG[name]) for name in ("rdi", "rsi", "rdx")]
        if pc == 0x8016F0:
            answer = bytes(u.mem_read(x, 128)).index(0)
        elif pc == 0x801EB0:
            u.mem_write(x, bytes(u.mem_read(y, n)))
            answer = x
        elif pc == 0x8023E0:
            answer = int(u.mem_read(x, n) != u.mem_read(y, n))
        elif pc == 0x802A80:
            self.freed.append(x)
            answer = 0
        elif pc == 0x34A1410:
            answer = self.allocation
            check(y < 128 and answer not in self.buffers, "unexpected allocation")
            self.buffers.add(answer)
        else:
            check(pc == 0x34A1470 and y in self.buffers, "unexpected string release")
            self.buffers.remove(y)
            answer = 0
        u.reg_write(REG["rax"], answer)

    def run(self, pc, *args, until=END, **regs):
        u = self.vm
        u.mem_write(SP-8, q(B+END))
        state = dict(zip(("rdi", "rsi", "rdx", "rcx", "r8", "r9"), args))
        for key, value in (state | {"rsp": SP-8, "eflags": 0x202} | regs).items():
            u.reg_write(REG[key], value)
        try:
            u.emu_start(B+pc, B+until, count=20000)
        except U.UcError as ex:
            raise RuntimeError(hex(u.reg_read(REG["rip"])-B), str(ex)) from ex
        check(u.reg_read(REG["rip"]) == B+until, "did not reach boundary", hex(pc))
        return u.reg_read(REG["rax"])

    def append(self, addr, name, remove):
        u = self.vm
        u.mem_write(addr, bytes(0x230))
        self.allocation = addr+0x300
        for a, s in ((TEMP, name), (TEMP+128, b"in.txt")):
            u.mem_write(a+16, q(a+32)+q(len(s))+s+b"\0")
        count = self.word(DB+0x48) >> 32
        self.run(0x118B260, addr, count, TEMP, TEMP+128, remove, until=0x118B611)
        check(self.word(addr) == B+VT and self.word(addr+0x28) == len(name)
              and u.mem_read(self.word(addr+0x20), len(name)) == name, "row constructor")
        u.mem_write(TEMP, q(addr))
        self.run(APPEND, DB+0x38, count, TEMP)
        check(self.word(TABLE+count*8) == addr and self.word(DB+0x48) >> 32 == count+1,
              "in-place append")

    def answer(self, key=KEY):
        u = self.vm
        u.mem_write(QUERY+16, q(QUERY+64)+q(len(key)))
        u.mem_write(QUERY+64, key+b"\0")
        self.reads.clear()
        chosen = self.run(LOOKUP, DB, QUERY)
        reads = self.reads.copy()
        self.reads.clear()
        u.mem_write(SP+0x30, q(QUERY+64)+q(len(key)))
        self.run(INLINE, until=SELECTED, rsp=SP)
        check(u.reg_read(REG["r14"]) == chosen and self.reads == reads, "inline vs helper")
        valid = self.run(self.word(self.word(chosen)+16)-B, chosen) & 255
        return dict(selected={ROW: "first", SECOND: "second", NULL: "null"}[chosen],
                    valid=valid, row_reads=reads)

    def fingerprint(self):
        return bytes(self.vm.mem_read(DB+0x40, 0x28)) + q(self.word(TABLE)) + bytes(
            self.vm.mem_read(ROW+0x20, 16)) + bytes(self.vm.mem_read(ROW+0x71, 1))


def replay(raw):
    m = Registry(raw)
    m.append(ROW, KEY, 1)
    before = m.answer()
    identity = m.fingerprint()
    check(m.run(REMOVE, DB) & 255 and m.freed == [ROW] and not m.buffers
          and m.word(DB+0x48) >> 32 == 0, "native removal")
    m.append(ROW, OTHER, 1)
    after = m.answer()
    check(m.fingerprint() == identity and before["valid"] == 1 and after["selected"] == "null",
          "same-address reuse")
    m.append(SECOND, KEY, 0)
    second = m.answer()
    check(second["selected"] == "second", "second row")
    u = m.vm
    # Empty allowlists. Both filter tables use the native empty-bucket
    # terminator; the name and source-path tests reach that terminator.
    u.mem_write(FILTER+0x38, b"\x01")
    for off in (0x40, 0x58):
        u.mem_write(FILTER+off, q(B+0x47EBA70))
    m.run(DISABLE, DB, FILTER)
    disabled = m.answer()
    check(disabled["selected"] == "null" and m.run(ENABLE, DB) & 255 and m.answer() == second,
          "disabled/enabled transition")
    d = Registry(raw)
    d.append(ROW, KEY, 0)
    d.append(SECOND, KEY, 0)
    duplicates = []
    for disabled_byte in (0, 1, 2):
        d.vm.mem_write(ROW+0x71, bytes([disabled_byte]))
        answer = d.answer()
        check(answer["selected"] == ("null" if disabled_byte == 1 else "first") and
              answer["valid"] == int(disabled_byte == 0) and answer["row_reads"] == [(0, 8)],
              "first match semantics", disabled_byte)
        duplicates.append(answer)
    return dict(reuse=[before, after], second=second, disabled=disabled, duplicate=duplicates)


def verify(original):
    return dict(original=ORIGINAL, structure=structure(original), observations=replay(original))


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes()), indent=2))
