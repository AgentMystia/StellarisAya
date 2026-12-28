"""Exercise the 27144646 rarity lookup while a row is live and during its removal.

Use the original key constructor, append, allocation dispatch and release, the
existing row constructor prefix, native table append, virtual deletion and
owner test. The emulator provides the allocator, string imports and synthetic
suffix records. A second invocation while deletion is stopped is an imposed
interleaving. It does not imply the game actually schedules such an invocation.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import struct

import unicorn as U

from patcher import NAME_LENGTH, ORIGINAL
from . import length_refinement as length, registry_lifetime as life
from .blocks import B, REG, SP, q
from .root_flow import require


DB, ROW, SECOND = life.DB, life.ROW, life.SECOND
OWNER, ATTACHED, ENUM = DB+0x8000, DB+0x9000, DB+0xA000
NAMES = DB + 0x100000
SUFFIXES = (b"common", b"rare", b"epic", b"exceptional")
SIZES = [27, 25, 25, 32]
AFTER_DELETE = 0xA586E4
LOOKUP = length.START
NEW, DELETE, BCMP = 0x801F30, 0x800400, 0x8023E0


class Owner(life.Registry):
    def __init__(self, raw):
        super().__init__(raw)
        u = self.vm
        # Restore both game-specific dispatchers stubbed in Registry. Allocation
        # and deallocation are now modeled only at operator new and delete.
        for pc in (0x34A1410, 0x34A1470):
            u.mem_write(B+pc, raw[pc:pc+1])
        for page in (0xB32000, 0xB35000, 0x354A000, 0x34B0000, 0x34B1000, 0x974000,
                     0x1A3D000, 0x11EF000, 0x3867000, 0x3898000):
            if any(lo <= B+page <= hi for lo, hi, _ in u.mem_regions()):
                continue
            u.mem_map(B+page, 4096, U.UC_PROT_READ | U.UC_PROT_EXEC)
            u.mem_write(B+page, raw[page:page+4096])
        for pc in (NEW, DELETE):
            u.mem_write(B+pc, b"\xc3")
            u.hook_add(U.UC_HOOK_CODE, self.library, begin=B+pc, end=B+pc)
        u.mem_map(B+0x4AE9000, 4096)
        u.mem_write(B+0x4AE9498, b"\x01")
        u.mem_write(B+0x4AE9480, q(ENUM)+struct.pack("<ii", 4, 4))
        u.mem_write(ENUM, bytes(range(4)))
        ids = struct.unpack_from("<4I", raw, 0x3867090)
        require(len(set(ids)) == 4 and max(ids) < 20000, "unexpected rarity IDs")
        u.mem_map(NAMES, 0x100000)
        u.mem_write(B+0x551DB00, b"\x01")
        u.mem_write(B+0x551DAE8, q(NAMES)+struct.pack("<iii", 20000, 20000, 20000))
        prefix = bytes(u.mem_read(B+life.PREFIX, 21))
        self.keys = [prefix + suffix for suffix in SUFFIXES]
        require([len(k) for k in self.keys] == SIZES, "key lengths")
        for index, suffix in zip(ids, SUFFIXES, strict=True):
            addr = NAMES + 48*index
            u.mem_write(addr+16, q(addr+32)+q(len(suffix))+suffix+b"\0")
        self.live = {}
        self.events, self.comparisons = [], []
        self.allocating = None
        self.fault = None
        u.hook_add(U.UC_HOOK_CODE, self.observation, begin=B+0x10761A5, end=B+0x10761A5)
        u.hook_add(U.UC_HOOK_CODE, self.observation, begin=B+0x1076247, end=B+0x1076247)
        u.hook_add(U.UC_HOOK_CODE, self.observation, begin=B+0x1A3D020, end=B+0x1A3D020)

    def observation(self, u, pc, size, user):
        if pc == B+0x10761A5:
            p = u.reg_read(REG["rsp"])
            data, n, cap = [self.word(p+i) for i in (0x30, 0x38, 0x40)]
            i = u.mem_read(p+15, 1)[0]
            require(n == SIZES[i] and self.live.get(data) == cap+1 == 43 and
                    u.mem_read(data, n+1) == self.keys[i]+b"\0", "invalid key")
            self.events.append(("key", i, n))
        elif pc == B+0x1076247:
            self.events.append(("selected", u.reg_read(REG["r14"])-DB))
        else:
            self.events.append(("membership", u.reg_read(REG["rsi"])-DB))

    def library(self, u, pc, size, user):
        where = pc-B
        if where in (0x34A1410, 0x34A1470):
            return
        x, y, n = [u.reg_read(REG[k]) for k in ("rdi", "rsi", "rdx")]
        if where == NEW:
            p = self.allocating
            if p is None:
                require(x in (22, 43), "unexpected query allocation", x)
                p = DB+(0xC000 if x == 22 else 0xD000)
            require(0 < x < 128 and p not in self.live, "unexpected allocation", x)
            self.live[p] = x
            self.events.append(("new", x))
            u.reg_write(REG["rax"], p)
        elif where == DELETE:
            self.events.append(("delete", self.live.pop(x)))
        elif where == BCMP:
            row = u.reg_read(REG["r14"])
            m = self.word(row+0x28)
            require(x == self.word(row+0x20) and self.live.get(y) == 43 and
                    n == min(m, u.reg_read(REG["rbp"])) and n > 0, "wrong comparison")
            self.comparisons.append((row-DB, m, n, u.reg_read(REG["rbp"])))
            # Nonzero glibc short masks require both ranges to be readable.
            # Let an unmapped operand fail here, even though its length differs.
            b = u.mem_read(y, n)
            try:
                a = u.mem_read(x, n)
            except U.UcError as e:
                require(e.errno == U.UC_ERR_READ_UNMAPPED, "unexpected read failure")
                self.fault = (row-DB, n)
                u.emu_stop()
                return
            require((m <= 15 and x == row+0x30) or self.live.get(x) == m+1,
                    "read outside live allocation")
            u.reg_write(REG["rax"], int(a != b))
        else:
            super().library(u, pc, size, user)

    def insert(self, row, name, remove):
        # Separate row storage from the text allocation so the allocator can
        # actually release a whole text page while keeping the row accessible.
        self.allocating = DB+(0xE000 if row == ROW else 0xF000)
        self.append(row, name, remove)
        self.allocating = None

    def find(self, member):
        u = self.vm
        u.mem_write(OWNER+0x2D0, q(ATTACHED)+struct.pack("<ii", 1, int(bool(member))))
        u.mem_write(ATTACHED+8, q(member))
        self.events.clear()
        self.comparisons.clear()
        self.reads.clear()
        # Separate frame for an independently scheduled lookup, even if
        # another VM context was stopped partway through removal.
        p = SP-0x808
        u.mem_write(p, q(B+life.END))
        try:
            result = self.run(LOOKUP, OWNER, 0, 13, rsp=p) & 255
        except ValueError as e:
            if (not self.fault or u.reg_read(REG["rip"]) != B+BCMP or
                    e.args != ("did not reach boundary", hex(LOOKUP))):
                raise
            result = None
        if result is not None:
            require(DB+0xC000 not in self.live and DB+0xD000 not in self.live, "retained key")
        return dict(result=result, events=self.events.copy(), rows=self.reads.copy(),
                    comparisons=self.comparisons.copy(), inaccessible=self.fault)


def scenario(raw, name, member=SECOND, remove=False):
    vm = Owner(raw)
    vm.insert(ROW, name, 1)
    vm.insert(SECOND, vm.keys[2], 0)
    if remove:
        p = vm.word(ROW+0x20)
        require(p == DB+0xE000 and vm.live[p] == len(name)+1, "expected name on heap")
        vm.run(life.REMOVE, DB, until=AFTER_DELETE)
        require(p not in vm.live and vm.word(ROW+0x20) == p and vm.word(life.TABLE) == ROW and
                vm.word(DB+0x48) >> 32 == 2 and vm.word(ROW+0x28) == len(name) and
                vm.word(ROW) == B+0x44F3390 and not vm.freed, "removal ordering")
        vm.vm.mem_unmap(p, 4096)
    return vm.find(member)


def verify(raw, candidate):
    require(sha256(raw).hexdigest() == ORIGINAL and sha256(candidate).hexdigest() == NAME_LENGTH,
            "expected 27144646 and v21name")
    length.instruction_contract(raw, candidate)
    good = []
    for n in (0, 1, 15, 16, 24, 25, 26, 27, 28, 32, 33, 63):
        trial = [scenario(image, b"x"*n) for image in (raw, candidate)]
        a, b = trial
        require(a["result"] == b["result"] == 2 and a["events"] == b["events"] and
                a["rows"] == b["rows"] == [(0, 8),(1, 8)]*3, "lifetime discrepancy", n)
        # Empty rows issue no comparison. The second row may also differ in
        # length, so use the actual arguments, independent of row position.
        keep = [r for r in a["comparisons"] if r[1] == r[3]]
        require(b["comparisons"] == keep, "incorrect suppression", n)
        good.append((n, len(a["comparisons"]), len(keep)))
    failed = [scenario(image, b"x"*24, remove=True) for image in (raw, candidate)]
    a, b = failed
    require(a["inaccessible"] == (ROW-DB, 24) and a["result"] is None and
            b["result"] == 2 and b["inaccessible"] is None, "missing lifetime counterexample")
    return dict(live=good, ordered_delete=dict(stock=a, v21name=b))


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("v21name", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.original.read_bytes(), args.v21name.read_bytes()), indent=1))
