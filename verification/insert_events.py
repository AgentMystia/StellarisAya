"""Machine events in ordinary, interrupted, full and overlapping insertions."""
from collections import Counter
from random import Random
from struct import pack, unpack_from

import unicorn as uc
from unicorn import x86_const as x86

from .blocks import B, END, REG, SP, Guest, q, registers
from .root_flow import require


START_END = {"copy": (0xa2ae3b, 0xa2ae5f), "merge": (0xa37d20, 0xa37d51),
             "link": (0xa2b113, 0xa2b13a), "scaled": (0xa2aef2, 0xa2af16)}
ALLOC = (0xa2b25a, 0xa2b3f8, 0xa3820d, 0xa2b5b6)
DEST, KEYS, ROWS, SOURCE, DESCRIPTOR = (END+i*4096 for i in range(1, 6))
SENTINEL = B+0x47c75f0
HELPERS = (0xa2b210, 0xa2b3b0, 0xa381c0, 0xa2b560, 0xa2b850)
SNAPSHOT = {**REG, "mxcsr": x86.UC_X86_REG_MXCSR,
            **{f"xmm{i}": x86.UC_X86_REG_XMM0+i for i in range(16)}}


class Machine:
    def __init__(self, data, *, allocate=False):
        self.allocate = allocate
        vm = self.vm = Guest(data).uc
        vm.mem_map(B+0x382a000, 4096, uc.UC_PROT_READ)
        vm.mem_write(B+0x382a000, data[0x382a000:0x382b000])
        exits = [B+e for _, e in START_END.values()]
        if allocate:
            vm.mem_map(B+0x801000, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
            for addr in (0x802200, 0x801eb0):
                vm.mem_write(B+addr, b"\xc3")
        else:
            exits += [B+x for x in ALLOC]
        vm.ctl_set_exits(exits)
        vm.hook_add(uc.UC_HOOK_CODE, self.step)
        vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.access)
        vm.hook_add(uc.UC_HOOK_MEM_INVALID, self.denied)
        self.initial = vm.context_save()

    def snapshot(self):
        return {k: self.vm.reg_read(reg) for k, reg in SNAPSHOT.items()}

    def step(self, vm, addr, size, _):
        pc = addr-B
        self.pcs.append(pc)
        if pc in HELPERS:
            self.calls.append((self.snapshot(), bytes(vm.mem_read(SP-160, 256))))
        if pc in (0xa2b3b5, 0xa2b3ba, 0xa381c5, 0xa381ca):
            self.frames.append((self.snapshot(), bytes(vm.mem_read(SP-160, 256))))
        if self.case == "red_zone" and pc == START_END[self.mode][1]-5:
            # Deliberately break the private-stack premise before CALL.
            # Keeping the native PUSHes repairs this word identically.
            value = int.from_bytes(vm.mem_read(SP-24, 8), "little")
            vm.mem_write(SP-24, q(value ^ 1))
        if self.allocate and pc in (0x802200, 0x801eb0, 0xa35030):
            self.callbacks.append((self.snapshot(), bytes(vm.mem_read(SP-160, 256))))
            if pc == 0x802200:
                size = vm.reg_read(REG["rdi"])
                require(0 < size < 4096, "unexpected allocation size")
                storage = END + 0x8000 + self.allocations*4096
                self.allocations += 1
                vm.reg_write(REG["rax"], storage)
            elif pc == 0x801eb0:
                target = vm.reg_read(REG["rdi"])
                source = vm.reg_read(REG["rsi"])
                length = vm.reg_read(REG["rdx"])
                require(length < 4096, "unexpected memcpy length")
                if length:
                    vm.mem_write(target, bytes(vm.mem_read(source, length)))
                vm.reg_write(REG["rax"], target)

    def access(self, vm, kind, address, size, value, _):
        pc = self.pcs[-1]
        if kind == uc.UC_MEM_WRITE:
            if 0xa2b3b0 <= pc < 0xa2b3ba or 0xa381c0 <= pc < 0xa381ca:
                prior = int.from_bytes(vm.mem_read(address, size), "little")
                require(size == 8 and address == SP-16-8*len(self.pushes), "stack progression")
                self.pushes.append(prior == value & ((1 << 64)-1))
            self.events.append((pc, "w", address, size, value & ((1 << (8*size))-1)))
            if address == SP-8:
                self.returns.append(value-B)
                if self.case == "interior":
                    # Publish one preexisting item between the caller's index
                    # load and the helper's independent length load.
                    offset = 0x14 if self.mode == "link" else (
                        0x1c if pc in (0xa2ae48, 0xa2aeff, 0xa37d2d) else 0x44)
                    vm.mem_write(DEST+offset, pack("<I", self.n+1))
            if self.case == "new_buffer" and address == DEST + self.count_offset:
                # Keep the final buffer load observable even with a dead
                # function result in the original copy and merge callers.
                vm.mem_write(DEST+self.count_offset-12, q(ROWS+0x600))
            if self.case == "publish" and not self.injected:
                # A common observable store, not an instruction number or
                # a native call absent in a previous build, is the cut.
                if self.mode == "link":
                    cut = ROWS+32*self.n+28
                else:
                    cut = DEST+0x1c
                if address == cut:
                    vm.mem_write(DEST+self.count_offset, pack("<I", self.n+1))
                    self.injected = True
        else:
            self.events.append((pc, "r", address, size))

    def denied(self, vm, kind, address, size, value, _):
        self.faults.append((self.pcs[-1], kind, address, size))
        return False

    def run(self, mode, case, n):
        start, stop = START_END[mode]
        self.mode, self.case, self.n = mode, case, n
        self.injected = False
        self.count_offset = 0x14 if mode == "link" else 0x44
        vm = self.vm
        vm.context_restore(self.initial)
        gen = Random(27144646 + n)
        self.events, self.pcs, self.calls, self.faults, self.returns = [], [], [], [], []
        self.frames, self.callbacks, self.pushes, self.allocations = [], [], [], 0
        vm.mem_write(DEST, gen.randbytes(0x5000))
        vm.mem_write(SP-256, gen.randbytes(384))
        new = pack("<QII", 0x0123456789abcdef, 71, 0xfedcba98)
        vm.mem_write(SOURCE, new)
        vm.mem_write(DESCRIPTOR+56, q(SOURCE))
        vm.mem_write(SP+0x38, q(DEST+0x30)+q(DEST+8))
        vm.mem_write(SP+0x48, q(DEST+0x30)+q(DEST+8))
        if self.allocate:
            vm.mem_write(END+0x8000, bytes(8192))
            vm.mem_write(DEST+8, q(END+0x7000))
            vm.mem_write(DEST+0x30, q(END+0x7000))
            vm.mem_write(END+0x7020, q(B+0xa35030))
        state = registers(gen)
        state["eflags"] |= gen.getrandbits(16) & 0x8d5
        if mode == "link":
            state.update(r13=DEST, rax=SOURCE)
            vm.mem_write(SP+0x10, q(SENTINEL))
            for row in range(n+2):
                vm.mem_write(ROWS+32*row+16, q(SENTINEL))
            table = {"fault_row": END-32*n, "private_slot": SP-96-32*n}.get(case, ROWS)
            vm.mem_write(DEST+8, pack("<QII", table, n if case == "full" else n+2, n))
        else:
            keys = {"fault_key": END-4*n, "private_slot": SP-64-4*n,
                    "popped_slot": SP-24-4*n}.get(case, KEYS+n%4)
            table = {"fault_row": END-16*n, "private_slot": SP-96-16*n,
                     "overlap": keys+4*n-16*n}.get(case, ROWS+n%16)
            vm.mem_write(DEST+16, pack("<QII", keys, n if case in ("full_key", "full_both") else n+2, n))
            vm.mem_write(DEST+56, pack("<QII", table, n if case in ("full", "full_both") else n+2, n))
            if mode in ("copy", "scaled"):
                state.update(rbp=DEST, r14=DESCRIPTOR, r12=16, r13=0)
                vm.mem_write(SP+0xc, new[8:12]+new)
                vm.reg_write(x86.UC_X86_REG_XMM0, int.from_bytes(new, "little"))
            else:
                source = END if case == "fault_source" else SOURCE
                state.update(r12=DEST, r14=source, r15=source+16, rsi=n)
                vm.mem_write(SP+0x18, new[8:12])
        for key, value in state.items():
            vm.reg_write(REG[key], value)
        try:
            vm.emu_start(B+start, 0, count=2000)
        except uc.UcError as error:
            if error.errno not in (uc.UC_ERR_WRITE_UNMAPPED, uc.UC_ERR_READ_UNMAPPED):
                raise
        pc = vm.reg_read(REG["rip"])-B
        if case.startswith("fault"):
            require(len(self.faults) == 1 and self.faults[0][2] == END,
                    "expected exact fault", mode, case, self.faults)
        elif case.startswith("full") and not self.allocate:
            require(pc in ALLOC, "expected growth edge", mode, case, pc)
        else:
            require(pc == stop, "caller continuation", mode, case, hex(pc))
        if case == "publish":
            require(self.injected, "missing publication cut")
        if case == "new_buffer":
            stride = 32 if mode == "link" else 16
            require(vm.reg_read(REG["rax"]) == ROWS+0x600+stride*n,
                    "new buffer was not used by the return pointer")
        if case == "popped_slot":
            require(vm.reg_read(REG["r15"]) & 0xffffffff == 71, "saved slot alias not reached")
        if case == "interior":
            require(vm.mem_read(DEST+self.count_offset, 4) == pack("<I", n+2),
                    "insert did not observe the extra item")
        if case == "red_zone":
            require(self.pushes == [True, False, True, True, True, True],
                    "second PUSH must repair R15's word")
        if self.allocate:
            require(self.allocations == (2 if case == "full_both" else 1),
                    "missing modeled allocation", case)
        buffers = bytes(vm.mem_read(END+0x8000, 8192)) if self.allocate else b""
        return dict(state=self.snapshot(), memory=bytes(vm.mem_read(DEST, 0x5000)), new=buffers,
                    stack=bytes(vm.mem_read(SP-256, 384)), calls=self.calls, events=self.events,
                    frames=self.frames, callbacks=self.callbacks, faults=self.faults,
                    returns=self.returns, pushes=self.pushes)


def cases(mode):
    return (["tail", "interior", "full", "new_buffer", "private_slot", "fault_row", "publish"] +
            ([] if mode == "link" else ["full_key", "fault_key", "overlap", "popped_slot", "red_zone"]) +
            (["fault_source"] if mode == "merge" else []))


def expected_pcs(native):
    """All executed instructions stay at their addresses except deleted work."""
    return [pc for i, pc in enumerate(native)
            if pc not in (0xa2b4a8, 0xa382e9, 0xa2b6e1) and
            not (pc == 0xa2b396 and i and native[i-1] == 0xa2b2e5)]


def verify(stock, candidate):
    simple = Machine(stock), Machine(candidate)
    alloc = Machine(stock, allocate=True), Machine(candidate, allocate=True)
    counts = Counter()
    observations = {}
    for mode in START_END:
        observations[mode] = {}
        extended = [] if mode == "link" else ["full", "full_key", "full_both"]
        for case, allocated in [(c, False) for c in cases(mode)] + [(c, True) for c in extended]:
            reference, trial = alloc if allocated else simple
            totals = Counter()
            for n in (*range(16), 24, 31, 63):
                old, new = (m.run(mode, case, n) for m in (reference, trial))
                for key in old:
                    require(old[key] == new[key], "insertion trace", mode, case, n, key)
                require(expected_pcs(reference.pcs) == trial.pcs, "instruction stream", mode, case, n)
                totals[(len(reference.pcs), len(trial.pcs))] += 1
                counts["trials"] += 1
                counts["call_entries"] += len(new["calls"])
                counts["returns_saved"] += len(new["returns"])
                counts["faults"] += len(new["faults"])
                counts["growth_boundary"] += int(case.startswith("full") and not allocated)
                counts["modeled_growth"] += int(allocated)
                counts["stack_repairs"] += new["pushes"].count(False)
                counts["same_value_pushes"] += new["pushes"].count(True)
                counts["replaced_buffers"] += int(case == "new_buffer")
                counts["interior"] += int(case == "interior")
                counts["publications"] += int(case == "publish")
            name = ("allocated_" if allocated else "") + case
            observations[mode][name] = [dict(stock=a, candidate=b, samples=count)
                                        for (a, b), count in sorted(totals.items())]
    return dict(counts=dict(counts), instructions=observations)


def publications(image):
    """Return final public lengths from the one-write, zero-index fixture."""
    runner = Machine(image)
    results = {}
    for mode in START_END:
        r = runner.run(mode, "publish", 0)
        n, = unpack_from("<I", r["memory"], runner.count_offset)
        results[mode] = n
    results["filter_second_amount"] = filter_pointer(image)
    results["retain_second_amount"] = retain_pointer(image)
    return results


def filter_pointer(image):
    """A single source-buffer publication while the first record is committed."""
    g = Guest(image)
    g.enter = B+0xa2add8
    g.exits = [B+0xa2afa8]
    vm = g.uc
    vm.ctl_set_exits(g.exits)
    vm.mem_map(B+0x47c7000, 4096, uc.UC_PROT_READ)
    table, replacement = END+0x6000, SOURCE+0x100
    vm.mem_write(B+0x47c7538, q(table))
    vm.mem_write(table+176+156, pack("<I", 1))
    vm.mem_write(DEST+16, pack("<QII", KEYS, 8, 0))
    vm.mem_write(DEST+56, pack("<QII", ROWS, 8, 0))
    vm.mem_write(DESCRIPTOR+56, pack("<QII", SOURCE, 8, 8))
    for start, second in ((SOURCE, 11), (replacement, 71)):
        rows = [pack("<QII", second if i == 1 else i, 1, 0) for i in range(8)]
        vm.mem_write(start, b"".join(rows))
    vm.mem_write(SP+0x30, q(100000)+q(DEST+0x30)+q(DEST+8))
    def publish(vm, access, address, size, value, _):
        if value == 1:
            vm.mem_write(DESCRIPTOR+56, q(replacement))
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, publish, begin=DEST+0x1c, end=DEST+0x1c)
    g.run(dict(rsp=SP, rbp=DEST, r14=DESCRIPTOR, r12=8, r15=1, rbx=0))
    require(vm.mem_read(DESCRIPTOR+56, 8) == q(replacement), "filter cut")
    require(vm.mem_read(DEST+68, 4) == pack("<I", 8), "filter count")
    return unpack_from("<Q", vm.mem_read(ROWS+16, 8))[0]


def retain_pointer(image):
    """Publish a fully prepared second destination before the first count."""
    g = Guest(image)
    g.enter = B+0xa2b0d9
    g.exits = [B+0xa2b155]
    vm = g.uc
    vm.ctl_set_exits(g.exits)
    obj, name, vt, replacement = END+0x6100, END+0x6200, END+0x6400, ROWS+0x100
    vm.mem_write(obj, q(vt))
    vm.mem_write(name, q(vt))
    vm.mem_write(vt+8, q(B+0xa28530))
    vm.mem_write(vt+0x58, q(B+0xa35020))
    vm.mem_write(DEST+8, pack("<QII", ROWS, 2, 0))
    rows = [pack("<QQQIB3x", obj, n, name, i, 1) for i, n in enumerate((17, 71))]
    vm.mem_write(SOURCE, b"".join(rows))
    vm.mem_write(replacement, rows[0]+q(obj)+q(11)+q(name)+bytes(8))
    vm.mem_write(SP+0x28, q(DESCRIPTOR))
    def publish(vm, access, address, size, value, _):
        if value == 1:
            vm.mem_write(DEST+8, q(replacement))
    vm.hook_add(uc.UC_HOOK_MEM_WRITE, publish, begin=DEST+0x14, end=DEST+0x14)
    g.run(dict(rsp=SP, r13=DEST, r14=SOURCE+64, r15=SOURCE))
    require(vm.mem_read(DEST+8, 8) == q(replacement), "retain cut")
    require(vm.mem_read(DEST+0x14, 4) == pack("<I", 2), "retain count")
    return unpack_from("<Q", vm.mem_read(replacement+40, 8))[0]
