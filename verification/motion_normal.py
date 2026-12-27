"""Index every D normalization access and check actual instruction windows at that index."""
from argparse import ArgumentParser
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from random import Random

import unicorn as uc

from benchmarks import trig_routes as domain, trig_routes_check as routes
from patcher import ORIGINAL, angle_product, build
from . import blocks, fixed_predicates, motion_exact as exact, motion_replay as replay, movement
from .mutation_refinement_roots import STATUS, compare_flags
from .root_flow import require


FILE = exact.HERE/"motion-normal.json"
H, P = domain.D_HALF, domain.D_PERIOD
LOAD, DOWN, UP, EXIT = 0x1c2b88c, 0x1c2b8b0, 0x1c2b8d0, routes.GATE_D
HALF, PERIOD = blocks.B+0x3af7758, blocks.B+0x3af7760
SOURCE, DEST = movement.OBJECT+0xb20, movement.ANGLE


@dataclass(frozen=True)
class Reduction:
    x: int

    def __post_init__(self):
        replay.number(self.x, signed=True)

    @property
    def steps(self):
        return (abs(self.x)+H-1)//P

    def value(self, i):
        require(type(i) is int and 0 <= i <= self.steps, "step index", i)
        return self.x + i*(-P if self.x > 0 else P)

    def event(self, index):
        """Zero-based data events from the actual +B20 load through the last comparison."""
        require(type(index) is int and 0 <= index < 3*(self.steps+1), "event index", index)
        i, part = divmod(index, 3)
        if not i:
            pcs = LOAD, 0x1c2b893, 0x1c2b89d
        elif self.x > 0:
            pcs = DOWN, DOWN+3, DOWN+6
        else:
            pcs = UP, UP+3, UP+8
        address = (PERIOD if i else SOURCE, DEST, HALF)[part]
        word = (P if i else self.x, self.value(i), H)[part]
        return (pcs[part], "write" if part == 1 else "read", address, 8, word)

    def registers(self, i, initial):
        """At loop head after i corrections, or at the first D instruction for i=N."""
        y = self.value(i)
        state = initial | dict(rax=y & replay.MASK, rcx=HALF)
        limit = -H
        if self.x > H:
            state["rsi"] = PERIOD
            if i < self.steps:
                limit = H
        state["rdx"] = limit & replay.MASK
        if self.x < -H:
            state["rdx"] = PERIOD
            if i:
                state["rsi"] = (-H) & replay.MASK
        pc = EXIT if i == self.steps else DOWN if self.x > H else UP
        state["rip"] = blocks.B+pc
        state["eflags"] = (initial["eflags"] & ~STATUS) | compare_flags(y & replay.MASK, limit & replay.MASK)
        return state


def proof():
    """Check the closed formula and both strict loop guards over signed inputs and all indices."""
    require(P == 2*H and H == exact.HALF, "normalization constants")
    common = f"""
      (declare-const x Int) (declare-const i Int)
      (assert (and (<= (- {replay.SIGN}) x) (< x {replay.SIGN})))
      (define-fun h () Int {H})
      (define-fun n () Int (div (+ (ite (< x 0) (- x) x) {H-1}) {P}))
      (define-fun y ((j Int)) Int (+ x (ite (> x 0) (- (* j {P})) (* j {P}))))
      (define-fun live () Bool (and (<= 0 i) (< i n)))
      (define-fun fits ((v Int)) Bool (and (<= (- {replay.SIGN}) v) (< v {replay.SIGN})))
    """
    checks = {
        "closed": "(and (<= 0 n) (= (= n 0) (and (<= (- h) x) (<= x h))))",
        "down": """(=> (and live (> x h))
            (and (> (y i) h) (> (y (+ i 1)) (- h))
                 (= (> (y (+ i 1)) h) (< (+ i 1) n))))""",
        "up": """(=> (and live (< x (- h)))
            (and (< (y i) (- h)) (< (y (+ i 1)) h)
                 (= (< (y (+ i 1)) (- h)) (< (+ i 1) n))))""",
        "width": "(=> live (and (fits (y i)) (fits (y (+ i 1)))))",
        "last": "(and (<= (- h) (y n)) (<= (y n) h))",
        "wrong_open_end": "(< (y n) h)",
    }
    solver = fixed_predicates.Solver()
    results = {}
    try:
        for name, claim in checks.items():
            script = f"(reset)(set-logic QF_LIA){common}(assert (not {claim}))(check-sat)".encode()
            answer = solver.run(solver.ctx, script).decode().strip()
            require(answer == ("sat" if name == "wrong_open_end" else "unsat"), "guard obligation", name)
            results[name] = dict(result=answer, query=sha256(script).hexdigest())
    finally:
        solver.close()
    return results


class Probe:
    """Execute the two actual loops without changing or skipping any instruction in a window."""
    def __init__(self, image):
        routes.inputs_d(image)
        vm = self.vm = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        for page, flags in ((LOAD & -4096, uc.UC_PROT_EXEC | uc.UC_PROT_READ),
                            (0x3af7000, uc.UC_PROT_READ)):
            vm.mem_map(blocks.B+page, 4096, flags)
            vm.mem_write(blocks.B+page, image[page:page+4096])
        vm.mem_map(movement.OBJECT, 0x4000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        vm.hook_add(uc.UC_HOOK_CODE, self.instruction)
        vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.memory)
        for i, reg in enumerate(replay.XMM):
            vm.reg_write(reg, (i+1)*(1 << 96)+i)
        self.initial = vm.context_save()

    def instruction(self, vm, pc, size, _):
        snap = replay.snapshot(vm)
        if pc-blocks.B in (UP, DOWN):
            self.heads.append(snap)
            if len(self.heads) > self.count:
                vm.emu_stop()
                return
        self.trace.append(snap)

    def memory(self, vm, kind, address, size, value, _):
        pc = vm.reg_read(blocks.REG["rip"])-blocks.B
        write = kind == uc.UC_MEM_WRITE
        word = replay.s64(value & replay.MASK) if write else int.from_bytes(vm.mem_read(address, size),
                                                                           "little", signed=True)
        self.events.append((pc, "write" if write else "read", address, size, word))

    def run(self, reduction, start, count):
        # Starting at y_(i-1) lets the real preceding correction construct RSI,
        # RDX, RFLAGS and the output slot for an interior step i.
        vm = self.vm
        vm.context_restore(self.initial)
        self.count = count
        self.trace, self.events, self.heads = [], [], []
        seed = blocks.registers(Random(27144646+reduction.x)) | dict(rbx=DEST, r13=movement.OBJECT)
        for key, word in seed.items():
            vm.reg_write(blocks.REG[key], word)
        if start and reduction.x < 0:
            # The negative setup preserves RSI. Restore the preceding comparison operand.
            vm.reg_write(blocks.REG["rsi"], (-H) & replay.MASK)
        local = Reduction(reduction.value(start))
        vm.mem_write(SOURCE, blocks.q(local.x & replay.MASK))
        vm.mem_write(DEST, b"\xa5"*8)
        vm.emu_start(blocks.B+LOAD, blocks.B+EXIT, count=128)
        terminal = replay.snapshot(vm)
        if terminal[0][tuple(blocks.REG).index("rip")] == blocks.B+EXIT:
            self.heads.append(terminal)
        require(len(self.heads) == count+1 and self.heads[-1] == terminal, "unexpected loop length")
        for j, snap in enumerate(self.heads):
            state = reduction.registers(start+j, seed)
            require(dict(zip(blocks.REG, snap[0], strict=True)) == state and snap[1:] == self.trace[0][1:],
                    "loop state", reduction.x, start, j)
        expected = [local.event(j) for j in range(3)]
        expected.extend(reduction.event(3+3*start+j) for j in range(3*count))
        require(self.events == expected and int.from_bytes(vm.mem_read(DEST, 8), "little", signed=True)
                == reduction.value(start+count), "normalization events", reduction.x, start)
        return self.trace, self.events, self.heads


def windows(n):
    if n <= 8:
        return [(0, n)]
    return [(max(0, i-1), 1+int(i > 0)) for i in (0, 1, n//2, n-2, n-1)]


def programs(stock, image):
    require(__debug__ and build.digest(stock) == ORIGINAL and build.digest(image) == angle_product.PRODUCT,
            "program")
    require(stock[LOAD:EXIT] == image[LOAD:EXIT], "changed loop")
    return Probe(stock), Probe(image)


def at_event(x, index, probes=None):
    r = Reduction(x)
    event = r.event(index)
    step = index//3
    result = dict(steps=r.steps, total=3*(r.steps+1), index=index, event=event,
                  correction=step, value=r.value(step))
    if probes:
        start = max(step-2, 0)
        a, b = (p.run(r, start, step-start) for p in probes)
        require(a == b and a[1][index-3*start] == event, "different indexed observation")
        result["registers_after_comparison"] = dict(zip(blocks.REG, a[2][-1][0], strict=True))
    return result


def audit(stock, image):
    probes = programs(stock, image)
    edge = (replay.SIGN-1-H)//P*P+H
    values = {0, -replay.SIGN, replay.SIGN-1} | {
        s*x for s in (-1, 1) for x in (H-1, H, H+1, 628319, P, P+H, P+H+1, 5*P+H, 6*P+H+1, edge)}
    cases = {}
    totals = dict(windows=0, instructions=0, memory=0, states=0)
    for x in sorted(values):
        r = Reduction(x)
        require(r.value(r.steps) == domain.normalize_d(x), "wrong closed endpoint", x)
        checked = []
        for start, count in windows(r.steps):
            a, b = (p.run(r, start, count) for p in probes)
            require(a == b, "different execution", x, start)
            totals["windows"] += 1
            for name, items in zip(("instructions", "memory", "states"), a, strict=True):
                totals[name] += len(items)
            checked.append(dict(start=start, count=count, before=r.value(start), after=r.value(start+count),
                                history=sha256(repr(a).encode()).hexdigest()))
        cases[str(x)] = dict(steps=r.steps, events=3*(r.steps+1), result=r.value(r.steps), windows=checked)
    return dict(stock=ORIGINAL, candidate=angle_product.PRODUCT, half=H, period=P,
                queries=proof(), coverage=totals, cases=cases)


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("stock", type=Path, nargs="?")
    cli.add_argument("image", type=Path, nargs="?")
    cli.add_argument("--slice", type=int, nargs=2, metavar=("WORD", "EVENT"))
    opts = cli.parse_args()
    if bool(opts.stock) != bool(opts.image):
        cli.error("both stock and image are required to execute a window")
    if opts.slice:
        machines = programs(opts.stock.read_bytes(), opts.image.read_bytes()) if opts.stock else None
        result = at_event(*opts.slice, probes=machines)
    elif opts.stock and opts.image:
        result = audit(opts.stock.read_bytes(), opts.image.read_bytes())
    else:
        cli.error("provide stock and image, or --slice WORD EVENT")
    print(json.dumps(result, sort_keys=True, indent=1))
