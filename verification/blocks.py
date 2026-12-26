"""Execute the changed intervals of both real ELFs at the same PIE address.

Use the actual outgoing branch and live registers as the contract. The only
substitution for the name loop is libc bcmp (specified pure byte comparison).
A read-only test heap ends at an unmapped page for exact-boundary cases.
"""

import json
import random
import struct

import capstone
import unicorn as U
from unicorn import x86_const as R

from patcher import build as patch

REG = {
    r: getattr(R, "UC_X86_REG_" + r.upper())
    for r in "rax rbx rcx rdx rdi rsi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip eflags".split()
}
ARG = {
    "econ_category": ("rsi", "rbp", "rdx", "rcx"),
    "econ_resource": ("rsi", "rbp", "rdi", "rcx"),
    "combine": ("rdi", "rcx", "rdx", "rbx"),
    "scale": ("rcx", "rax", "rdi", "rdx"),
    "ship_a": ("rcx", "rdx", "rax", "r9"),
    "ship_b": ("rcx", "rdx", "rdi", "r11"),
    "flag": ("rdx", "rbx", "rax", "rcx"),
    "cap_dd": ("rcx", 0xDD, "rdx", "rax"),
    "cap_de": ("rsi", 0xDE, "rdx", "rcx"),
    "cap_fc": ("rsi", 0xFC, "rdi", "rdx"),
    "cap_179": ("rsi", 0x179, "rdi", "rdx"),
    "cost_1": ("rdx", "rbp", "rcx", "rax"),
    "cost_2": ("rdx", "rbp", "rcx", "rax"),
    "cost_3": ("rdx", "rbp", "rcx", "rax"),
    "cost_4": ("rdx", "r14", "rcx", "rax"),
    "cost_5": ("rdx", "rbp", "rcx", "rax"),
}
B = 0x55BC0A400000
STACK = 0x7FAA00020000
END = 0x20F000000
HEAP = END - 0x200000
SP = STACK - 0x200
DUMMY = HEAP + 0x1800


def q(x):
    return struct.pack("<Q", x)


class Guest:
    def __init__(self, raw):
        # The ordered variants thread the combine miss straight into the
        # merge-insertion block. Read that block address from the actual
        # image instead of pinning one variant's layout.
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        md.detail = True
        a = next(md.disasm(raw[0x59101ED:0x59101F3], 0x59101ED), None)
        b = next(md.disasm(raw[0xA37D20:0xA37D25], 0xA37D20), None)
        self.merge = (b.operands[0].imm
                      if b is not None and b.mnemonic == "jmp" and b.operands[0].type == 2
                      else None)
        self.threaded = (a is not None and a.mnemonic == "je" and self.merge is not None
                         and a.operands[0].imm == self.merge)
        entry = patch.SITES["extract"][1]
        self.moved_store = raw[entry : entry + 2] != b"\x0f\x29"
        uc = self.uc = U.Uc(U.UC_ARCH_X86, U.UC_MODE_64)
        uc.ctl_exits_enabled(True)
        uc.mem_map(STACK - 0x4000, 0x4000, U.UC_PROT_READ | U.UC_PROT_WRITE)
        uc.mem_map(HEAP, END - HEAP, U.UC_PROT_READ)
        uc.mem_map(B + 0x4AC2000, 0x1000, U.UC_PROT_READ)
        uc.mem_write(B + 0x4AC2F70, q(DUMMY))
        areas = {
            0xA28000, 0xA35000, 0xA75000, 0x1038000, 0x104C000, 0x1249000, 0x1E9B000, 0x2D80000,
            0x802000,
            0x3829000,
            0x1076000,
            0xA2B000,
            0xA2A000,
            0x118E000,
            0xA34000,
            0x11EF000,
            0x1A3D000,
        }
        for _, a, b, x, y in patch.SITES.values():
            areas.update(u & ~4095 for u in [a, b, x, y])
        for addr in areas:
            uc.mem_map(B + addr, 4096, U.UC_PROT_READ | U.UC_PROT_EXEC)
            uc.mem_write(B + addr, raw[addr : addr + 4096])
        # bcmp returns zero iff the two byte ranges are equal.
        uc.mem_write(B + 0x8023E0, b"\xc3")

        def bcmp(uc, pc, n, unused):
            p, qptr, size = [uc.reg_read(REG[r]) for r in ("rdi", "rsi", "rdx")]
            uc.reg_write(REG["rax"], int(uc.mem_read(p, size) != uc.mem_read(qptr, size)))

        uc.hook_add(U.UC_HOOK_CODE, bcmp, begin=B + 0x8023E0, end=B + 0x8023E0)
        uc.mem_map(END + 0x1000, 0xB000, U.UC_PROT_READ | U.UC_PROT_WRITE)
        # The new executable page and the optional check code have virtual
        # addresses distinct from their file offsets.
        if len(raw) > 0x47EB000:
            elf = patch.ELFFile(patch.io.BytesIO(raw))
            for seg in elf.iter_segments():
                va = seg["p_vaddr"]
                if seg["p_type"] == "PT_LOAD" and seg["p_flags"] == 5 and va >= 0x5900000:
                    length = (seg["p_memsz"] + 4095) & ~4095
                    uc.mem_map(B + va, length, U.UC_PROT_READ | U.UC_PROT_EXEC)
                    uc.mem_write(B + va, seg.data())
                    if va == 0x5900000:
                        uc.mem_map(B + 0x5700000, 4096)

    def configure(self, name):
        _, a, b, yes, no = patch.SITES.get(name) or patch.UI_PREFETCH[name]
        if name == "combine" and self.threaded:
            no = self.merge
        self.enter = B + a
        self.exits = [B + 0x107627B] if name == "rarity" else [B + yes, B + no]
        self.uc.ctl_set_exits(self.exits)

    def run(self, regs):
        uc = self.uc
        for key, val in regs.items():
            uc.reg_write(REG[key], val)
        try:
            uc.emu_start(self.enter, 0, count=300000)
        except U.UcError as exc:
            raise RuntimeError(
                f"{self.enter - B:x} faulted at {uc.reg_read(REG['rip']) - B:x}, expected {[hex(i - B) for i in self.exits]}"
            ) from exc
        ip = uc.reg_read(REG["rip"])
        if ip not in self.exits:
            raise RuntimeError(f"stopped early at {ip - B:x}")
        return ip - B


def registers(rng):
    return {
        **{k: rng.getrandbits(64) for k in REG if k not in ("rip", "eflags")},
        "rsp": SP,
        "eflags": 0x202,
    }


def test_append(guests, count, seed):
    rng = random.Random(seed)
    obj = END + 0x1000
    ids_start = obj + 0x400
    values_start = obj + 0x3000
    _, entry, _, done, slow = patch.SITES["append"]
    # The emulator bakes the exit PC into a translated block. Keep the
    # fallback and normal cases separate and invalidate on a PC change.
    for i in sorted(range(count + 64), key=lambda v: v % 4 < 2):
        n = rng.randrange(1440) if i >= 64 else i // 4
        a, b = n + int(i % 4 != 0), n + int(i % 4 != 1)
        record = rng.randbytes(16)
        value = record[8:12]
        regs = registers(rng)
        # At the append site the caller holds a source descriptor, the
        # byte length and this row's offset. Include non-final rows.
        regs.update(rbp=obj, r14=HEAP+0x4000, r12=16*(1+i%8), r13=16*((i//8)%(1+i%8)))
        initial = bytearray(rng.randbytes(0xA000))
        struct.pack_into("<QII", initial, 0x10, ids_start, a, n)
        struct.pack_into("<QII", initial, 0x38, values_start, b, n)
        limit = done if min(a, b) > n else slow
        expected = bytearray(initial)
        if limit == done:
            struct.pack_into("<I", expected, 0x1C, n + 1)
            struct.pack_into("<I", expected, 0x44, n + 1)
            struct.pack_into("<4s", expected, 0x400 + 4 * n, value)
            struct.pack_into("<16s", expected, 0x3000 + 16 * n, record)
        for g in guests:
            uc = g.uc
            g.enter = B + entry
            if getattr(g, "exits", []) != [B + limit]:
                uc.ctl_remove_cache(B + entry, B + done + 8)
                g.exits = [B + limit]
                uc.ctl_set_exits(g.exits)
            uc.mem_write(obj, bytes(initial))
            uc.mem_write(regs["r14"]+0x38, q(END-regs["r12"]))
            uc.mem_write(END-regs["r12"]+regs["r13"],record)
            uc.mem_write(SP + 12, value + (bytes(16) if g.moved_store else record))
            uc.mem_write(SP + 0x38, q(obj + 0x30) + q(obj + 8))
            uc.reg_write(R.UC_X86_REG_XMM0, int.from_bytes(record, "little"))
            g.run(regs)
            assert uc.mem_read(obj, len(expected)) == expected, (i, n, a, b)
            for key in ("rsp", "rbx", "rbp", "r12", "r13", "r14", "r15"):
                assert uc.reg_read(REG[key]) == regs[key], (i, key)
            if limit == slow:
                assert uc.reg_read(REG["rdi"]) == obj + 8 and uc.reg_read(REG["rsi"]) == n
                assert bytes(uc.mem_read(SP + 12, 20)) == value + record
    return count + 64


def test_chain(guests, count, seed):
    """Run the whole masked unit-multiplier loop body with an uninitialized spill."""
    rng = random.Random(seed)
    obj = END + 0x1000
    table = HEAP + 0x120000
    for g in guests:
        g.enter = B + 0xA2AE11
        g.exits = [B + 0xA2AE00, B + 0xA2AE5F]
        g.uc.ctl_set_exits(g.exits)
    for i in range(count + 64):
        n = rng.randrange(64)
        key = rng.randint(-1024, 1024)
        record = rng.randbytes(8) + struct.pack("<i", key) + rng.randbytes(4)
        flags = rng.getrandbits(32)
        mask, exclude = [
            (0, 0),
            (0xFFFFFFFF, 0),
            (flags, flags),
            (1 << rng.randrange(32), 0),
            (rng.getrandbits(32), rng.getrandbits(32)),
        ][i % 5]
        take = bool(flags & mask) and not flags & exclude
        regs = registers(rng)
        regs.update(rax=table, rbp=obj, rbx=exclude, rcx=END - 16, r12=16, r13=0,
                    r14=HEAP+0x4000, r15=mask)
        initial = bytearray(rng.randbytes(0x800))
        struct.pack_into("<QII", initial, 0x10, obj + 0x80, n + 1, n)
        struct.pack_into("<QII", initial, 0x38, obj + 0x200, n + 1, n)
        expected = bytearray(initial)
        if take:
            struct.pack_into("<I", expected, 0x1C, n + 1)
            struct.pack_into("<I", expected, 0x44, n + 1)
            struct.pack_into("<i", expected, 0x80 + 4 * n, key)
            struct.pack_into("<16s", expected, 0x200 + 16 * n, record)
        for g in guests:
            uc = g.uc
            uc.mem_write(obj, bytes(initial))
            uc.mem_write(END - 16, record)
            uc.mem_write(regs["r14"]+0x38, q(END-16))
            uc.mem_write(table + key * 0xB0 + 0x9C, struct.pack("<I", flags))
            uc.mem_write(SP + 12, rng.randbytes(20))
            uc.mem_write(SP + 0x38, q(obj + 0x30) + q(obj + 8))
            uc.reg_write(R.UC_X86_REG_XMM1, rng.getrandbits(128))
            ip = g.run(regs)
            assert ip == (0xA2AE5F if take else 0xA2AE00), (i, key, ip)
            assert uc.mem_read(obj, len(expected)) == expected, (i, n, key)
            for reg in ("rsp", "rbx", "rbp", "r12", "r13", "r14", "r15"):
                assert uc.reg_read(REG[reg]) == regs[reg], (i, reg)
    return count + 64


def test_extract(guests, count, seed):
    rng = random.Random(seed)
    for g in guests:
        g.configure("extract")
    for i in range(count + 32):
        record = rng.randbytes(16)
        key = int.from_bytes(record[8:12], "little", signed=True)
        regs = registers(rng)
        for g in guests:
            g.uc.reg_write(R.UC_X86_REG_XMM0, int.from_bytes(record, "little"))
            g.run(regs)
            assert g.uc.reg_read(REG["rcx"]) == key % (1 << 64)
            assert g.uc.mem_read(SP + 12, 4) == record[8:12]
            assert g.uc.reg_read(R.UC_X86_REG_XMM0) == int.from_bytes(record, "little")
    return count + 32


def vectors(rng, count):
    for length in range(1, 18):
        for mask in range(256):
            yield length, [i for i in range(length) if (mask >> (i % 8)) & 1]
    # Sweep each lane on both sides of the block and overlap boundaries.
    for n in range(8, 50):
        for j in range(n):
            yield n, [j]
            if j + 8 < n:
                yield n, [j, j + 8, n - 1]
    for n in [31, 32, 33, 63, 64, 65, 128, 255, 256, 257, 511, 512, 513, 1023, 1600, 3320, 8191]:
        for pos in ([], [0], [n - 1], [n // 2], [n // 2, n - 1]):
            yield n, pos
    for _ in range(count):
        n = rng.randint(1, 384)
        yield n, [rng.randrange(n) for _ in range(rng.randrange(4))]


def ids(guests, name, count, seed):
    rng = random.Random(seed)
    width = 2 if name == "flag" else 4
    p, k, off, length = ARG[name]
    _, a, b, yes, no = patch.SITES[name]
    for g in guests:
        g.configure(name)
    for i, (n, matches) in enumerate(vectors(rng, count), 1):
        needle = rng.randbytes(width) if isinstance(k, str) else struct.pack("<I", k)
        raw = bytearray(rng.randbytes(n * width))
        for j in matches:
            raw[j * width : (j + 1) * width] = needle
        actual = next((j for j in range(n) if raw[j * width : j * width + width] == needle), n)
        base = END - len(raw) - (0 if i % 2 else rng.randrange(16))
        unit = 1 if width == 2 else 4
        regs = registers(rng)
        regs.update({p: base, off: 0, length: n * unit})
        if isinstance(k, str):
            regs[k] = int.from_bytes(needle, "little")
        results = []
        for g in guests:
            g.uc.mem_write(base, bytes(raw))
            ip = g.run(regs)
            if name == "combine" and g.threaded and ip == g.merge:
                ip = no  # same state as the original jump to this instruction
            v = {r: g.uc.reg_read(REG[r]) for r in regs if r != "r10"}
            assert ip == (yes if actual != n else no) and v[off] == unit * actual, (
                name,
                i,
                ip,
                v[off],
                n,
                actual,
            )
            results.append((ip, v))
        assert results[0] == results[1], (name, i, n, matches, results)
    return i


def test_names(guests, count, seed):
    rng = random.Random(seed)
    for g in guests:
        g.configure("rarity")
    table = HEAP + 0x2000
    records = HEAP + 0x10000
    keys = HEAP + 0x100000
    owner = HEAP + 0x600
    rows = HEAP + 0xB00
    real_vtable = HEAP + 0x1000
    null_vtable = HEAP + 0x1100
    for g in guests:
        g.uc.mem_write(DUMMY, q(null_vtable))
        g.uc.mem_write(null_vtable + 0x10, q(B + 0xA34FE0))
        g.uc.mem_write(real_vtable + 0x10, q(B + 0x118E730))

    def cases():
        for n in [0, 1, 2, 7, 8, 9, 15, 16, 17, 23, 24, 25, 26, 27, 31, 32, 33, 48, 65, 127]:
            key = rng.randbytes(n)
            for vals in (
                [key],
                [key, key],
                [key + b"x", key],
                [key[:-1]],
                [key[:-1], key + b"0"],
                [key + b"0", key, key],
            ):
                for bad in ([], [0], [1]):
                    yield key, vals, bad
            for j in range(n):
                yield key, [key[:j] + bytes([key[j] ^ 1]) + key[j + 1 :], key], []
        for m in (b"common", b"rare", b"epic", b"exceptional"):
            key = b"space_critter_rarity_" + m
            vals = [rng.randbytes(rng.randrange(1, 44)) for _ in range(3320)]
            vals[2166] = key
            yield key, vals, []
        for trial in range(count):
            key = rng.randbytes(rng.randrange(99))
            size = (
                rng.choice([63, 64, 65, 127, 128, 129, 256])
                if trial % 4 == 0
                else rng.randrange(1, 42)
            )
            vals = [rng.randbytes(rng.randrange(90)) for _ in range(size)]
            for i in range(rng.randrange(4)):
                vals[rng.randrange(len(vals))] = key
            yield key, vals, [rng.randrange(len(vals))]

    executed = 0
    for i, (key, vals, disabled) in enumerate(cases(), 1):
        entries = bytearray(len(vals) * 128)
        names = bytearray()
        arr = bytearray()
        order = list(range(len(vals)))
        if i % 3 == 0:
            order.reverse()
        elif i % 3 == 1:
            rng.shuffle(order)
        addresses = [records + 128 * j for j in order]
        for k, s in enumerate(vals):
            j = order[k]
            arr.extend(q(addresses[k]))
            struct.pack_into("<Q", entries, 128 * j, real_vtable)
            struct.pack_into("<QQ", entries, 128 * j + 32, keys + len(names), len(s))
            entries[128 * j + 0x71] = 1 if k in disabled else 0
            names.extend(s)
        idx = next((k for k, v in enumerate(vals) if v == key), -1)
        expect = DUMMY if idx in disabled or idx == -1 else addresses[idx]
        regs = registers(rng)
        regs.update(rax=HEAP, rbx=len(vals))
        for g in guests:
            for addr, data in (
                (HEAP + 0x40, q(table)),
                (table, arr),
                (records, entries),
                (keys, names),
                (SP + 0x18, q(owner)),
                (END - len(key), key),
                (SP + 0x30, q(END - len(key)) + q(len(key))),
            ):
                if data:
                    g.uc.mem_write(addr, bytes(data))
        # Exercise both lookup and membership. Only BL and the saved low
        # result byte are live across cleanup. Invalid/dangling nonmatching
        # members are not dereferenced by either guest.
        members = [
            [],
            [addresses[0]],
            [addresses[-1]],
            [records, expect],
            [END + 0x40000],
            [addresses[0] + (1 << 32)],
            [0],
        ]
        if idx >= 0:
            members.append([addresses[idx]])
        if i > 825 and len(vals) < 3000:
            members = [members[rng.randrange(len(members))]]
        for attached in members:
            executed += 1
            current = i % 4
            for g in guests:
                g.uc.mem_write(SP + 0xF, bytes([current, 13, 0, 0, 0]))
                g.uc.mem_write(
                    owner + 0x290, struct.pack("<QII", rows, len(attached), len(attached))
                )
                for k, v in enumerate(attached):
                    g.uc.mem_write(rows + 40 * k + 8, q(v))
                g.run(regs)
                found = expect != DUMMY and expect in attached
                assert (g.uc.reg_read(REG["rbx"]) & 255) == int(not found), (i, idx, attached)
                assert g.uc.mem_read(SP + 0x10, 1)[0] == (current if found else 13)
                assert g.uc.reg_read(REG["rsp"]) == SP
                assert bytes(g.uc.mem_read(SP + 0x30, 16)) == q(END - len(key)) + q(len(key))
    from . import ordered
    return executed + ordered.boundaries(guests)


def compare(folder, raw, seed, count, audit=None):
    from . import composition, movement, trigger_entry, year

    man = json.loads((folder / "manifest.json").read_text())
    target = (folder / "stellaris").read_bytes()
    if patch.digest(raw) != patch.SHA or patch.digest(target) != man["sha256"]:
        raise RuntimeError("image identity")
    if audit is not None:
        info = json.loads((audit / "audit.json").read_text())
        target = (audit / "stellaris").read_bytes()
        assert info["candidate"] == man["sha256"] and info["sha256"] == patch.digest(target)
        print("additional in-process comparison", info["sha256"])
    print("original", patch.SHA, "candidate", man["sha256"], "seed", seed, flush=True)
    if audit is None:
        trigger_entry.verify(raw, target)
    composition.verify(raw, target, seed=seed)
    movement.verify(raw, target, seed=seed)
    year.compare(raw, target, man["features"], count, seed)
    guests = [Guest(raw), Guest(target)]
    if any(r["name"] == "extract" for r in man["regions"]):
        print("extract:", test_extract(guests, count, seed), "cases ok", flush=True)
    if "append" in man["features"]:
        print("append:", test_append(guests, count, seed), "cases ok", flush=True)
        print(
            "chain:", test_chain([Guest(raw), Guest(target)], count, seed), "cases ok", flush=True
        )
    for name in ("rarity", *ARG):
        if patch.SITES[name][0] not in man["features"]:
            continue
        n = test_names(guests, count, seed) if name == "rarity" else ids(guests, name, count, seed)
        print(f"{name}: {n} cases ok", flush=True)
