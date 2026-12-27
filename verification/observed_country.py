"""Independent stock and final-product country calls from local ordered inputs.

The observation starts *after* evaluating any script expression. For a literal
enter at the real function prologue. For an expression only check the suffix
from the computed 16-bit key. The live hit index is independent of both guests.
"""
from struct import pack
import unicorn as uc

from benchmarks import flag_country as layout, flag_trace_data as values
from . import random_event_fixture as sim, blocks, motion_replay
from .root_flow import require

VTABLE = 0x4736450
AFTER_GETTER = 0x4736000
GLOBAL, WORLD, DIRECT = 0x4735d20, 0x4acf698, 0x2d95140
START, KEY, LOOKUP, SCAN = 0x2d7f290, 0x2d7f2d1, 0x2d7f2da, 0x2d7f2e0
HIT, MISS = 0x2d7f307, 0x2d7f301
SP = sim.TOP-0x10008


def source(row):
    table = row["vtable"]
    if table == VTABLE and row["getter"] == layout.GET and row.get("mask") == 4 and row["resolved"]:
        return "country"
    if table == GLOBAL and row["getter"] == DIRECT:
        return "global"
    if table == AFTER_GETTER and (row.get("mask") != 0x20000000 or row["getter"] != layout.GET):
        return None
    if (type(table) is int and 0x4400000 <= table < 0x4800000 and
            type(row["getter"]) is int and not row["resolved"] and "country" not in row):
        return "scan"
    return None


def question(row):
    require(row["kind"] == "flag" and "error" not in row, "incomplete scan")
    role = source(row)
    require(role and row["trigger"], "unknown dispatch")
    if role == "country":
        require(not row["cached"] and 0 <= row["country"] < 2**32 and
                (row["country"] & 0xffffff) < 65536, "unsupported getter")
    else:
        require(not row["resolved"] and "country" not in row, "unexpected object identity")
    require(row["key_stable"] and row["unchanged"] and row["table_stable"]
            and row["before"] == row["current"] == row["after"], "unstable getter")
    require(type(row["literal"]) is bool and (not row["literal"] or row["key_ok"]),
            "unconfirmed literal")
    item = values.Row(tuple(row["items"]), row["offset"], row["size"],
                      row["key"], row["observed"]).validate()
    require(row["eax"] == max(0, item.index) and len(item.words) <= row["capacity"] < 2**32,
            "different live result")
    return item


class Call(sim.Guest):
    def __init__(self, image):
        super().__init__(image)
        for table in (VTABLE, AFTER_GETTER):
            require(self.get(sim.BASE+table+0x20) == sim.BASE+START and
                    self.get(sim.BASE+table+0x100) == sim.BASE+layout.GET, "flag dispatch")
        self.trigger = self.alloc(0x280)
        self.scope = self.alloc(0x100)
        self.database = self.alloc(0x40)
        self.obj = self.alloc(0x2000)
        self.world = self.alloc(0x300)
        self.write(sim.BASE+WORLD, sim.q(self.world))
        self.fallback = self.alloc(0x2000)
        self.slots = self.alloc(65536*16)
        self.storage = (self.alloc(65536*2+4096)+4095) & -4096
        self.write(sim.BASE+layout.DATABASE, sim.q(self.database))
        self.write(sim.BASE+layout.FALLBACK, sim.q(self.fallback))
        self.write(self.trigger, sim.q(sim.BASE+VTABLE))
        self.write(self.database+0x18, sim.q(self.slots)+sim.pack(65536))
        self.write(self.scope+8, sim.q(4))
        self.cuts = []
        self.events = []
        for point in (LOOKUP, SCAN, HIT, MISS):
            self.watch(point, self.cut)
        self.hooks.append(self.uc.hook_add(uc.UC_HOOK_MEM_WRITE | uc.UC_HOOK_MEM_READ, self.access))

    def cut(self, vm, addr, size, data):
        self.cuts.append((addr-sim.BASE, motion_replay.snapshot(vm), len(self.events)))

    def access(self, vm, action, addr, size, value, _):
        if action == uc.UC_MEM_WRITE:
            require(SP-0x100 <= addr < addr+size <= SP and size <= 8, "unexpected country store")
            payload = sim.q(value)[:size]
        else:
            payload = bytes(vm.mem_read(addr, size))
        self.events.append((action, addr, payload))

    def execute(self, row):
        item = question(row)
        role = source(row)
        scan_only = role == "scan"
        require(self.get(sim.BASE+row["vtable"]+0x20) == sim.BASE+START and
                self.get(sim.BASE+row["vtable"]+0x100) == sim.BASE+row["getter"], "observed vtable")
        descriptor = self.world+0x290 if role == "global" else self.obj+0x1e88
        self.write(self.trigger, sim.q(sim.BASE+row["vtable"]))
        self.write(self.scope+8, sim.q(row.get("mask",0)))
        addr = self.storage+item.offset
        if role == "country":
            ident = sim.pack(row["country"])
            self.write(self.slots+16*(row["country"] & 0xffffff)+8, sim.q(self.obj))
            self.write(self.obj+32, ident)
            self.write(self.scope+0x10, ident)
        self.write(descriptor+0x10, sim.q(addr)+sim.pack(row["capacity"], item.count))
        self.write(addr, pack(f"<{len(item.words)}H", *item.words))
        self.write(self.trigger+0x210, pack("<H", item.key if row["literal"] else item.key ^ 0xffff))
        self.write(self.trigger+0x230, sim.q(0 if row["literal"] else 1))
        self.write(SP-0x100, b"\x91"*0x100+sim.q(sim.STOP))
        self.cuts.clear()
        self.events.clear()
        self.imports.clear()
        if row["literal"] and not scan_only:
            result = self.call(START, self.trigger, self.scope)
        else:
            self.uc.context_restore(self.old)
            self.write(SP-24, sim.q(0, 0, 0))
            for k, v in dict(rsp=SP-24, rbx=item.key, r14=self.scope, r15=self.trigger).items():
                self.uc.reg_write(blocks.REG[k], v)
            if scan_only:
                self.uc.reg_write(blocks.REG["rax"], descriptor)
            self.run(SCAN if scan_only else KEY, sim.STOP)
            result = self.uc.reg_read(blocks.REG["rax"])
        sites = [LOOKUP, SCAN, MISS if item.index < 0 else HIT]
        values_at_sites = [sim.BASE+row["vtable"], descriptor, row["eax"]]
        if scan_only:
            sites, values_at_sites = sites[1:], values_at_sites[1:]
        require([x[0] for x in self.cuts] == sites
                and result == item.result and not self.imports, "different flag result")
        for cut, expected in zip(self.cuts, values_at_sites, strict=True):
            regs = dict(zip(blocks.REG, cut[1][0], strict=True))
            require(regs["rax"] == expected and regs["rbx"] & 65535 == item.key, "wrong live index or object")
        reads = [(a, payload) for op, a, payload in self.events
                 if op == uc.UC_MEM_READ and self.storage <= a < self.storage+65536*2+4096]
        require(reads == [(addr+i*2, pack("<H", v)) for i, v in enumerate(item.words[:item.reads])],
                "different order, width or count of comparisons")
        return (result, tuple(self.events), tuple(self.cuts), motion_replay.snapshot(self.uc),
                bytes(self.uc.mem_read(SP-0x100, 0x108)))


def pair(engines, row):
    a, j = engines
    actual = a.execute(row)
    require(actual == j.execute(row), "country joins or access history")
    return actual
