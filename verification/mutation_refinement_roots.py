"""Joint refinement of the three integer distance loops in Linux 27144646.

The observation point is the first instruction after the descent (before
TEST), or the DIV exception itself. The tested instructions are pure integer
operations between two boundaries reached through their ordinary CFG.
"""
from hashlib import sha256
from io import BytesIO
from math import isqrt
from random import Random
from struct import pack, unpack_from

import capstone as cs
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, build, unwind
from . import blocks, fixed_predicates, root_flow, root_induction


SIGN = 1 << 63
WORD = 1 << 64
MASK = WORD - 1
STATUS = 0x8d5                       # OF SF ZF AF PF CF
ROOT_LIMIT = 3037000499
LOOPS = root_flow.LOOPS
require = root_flow.require


def induction():
    """Solver obligations supplementing the positive descent invariant."""
    solver = fixed_predicates.Solver()
    checks = {}

    def prove(name, formula, result="unsat", logic="QF_BV"):
        script = f"(reset)(set-option :timeout 10000)(set-logic {logic}){formula}(check-sat)"
        answer = solver.run(solver.ctx, script.encode()).decode().strip()
        require(answer == result, name, result, answer)
        checks[name] = answer

    def word(name, bits=64):
        return f"(declare-const {name} (_ BitVec {bits}))"

    def integers(name, decl, predicate, result="unsat"):
        prove(name, decl + "(assert " + predicate + ")", result, "QF_NIA")

    try:
        root_induction.run(prove, word)

        # The real guards are unsigned JB then signed JLE after TEST.
        prove("guard partition", word("n") + """
          (define-fun small () Bool (bvult n (_ bv2 64)))
          (define-fun fallback () Bool (bvsle n (_ bv0 64)))
          (assert (and (not small)
            (distinct fallback (= ((_ extract 63 63) n) #b1))))""")
        # At every successful terminal CMP the two operands are r or
        # (r+1,r). AF in the latter case is set iff the low nibble wraps.
        f = fixed_predicates.cmp_flags("a", "r", 64)
        prove("all terminal CMP flags", word("a") + word("r") + """
          (assert (bvule r (_ bv3037000499 64)))
          (assert (or (= a r) (= a (bvadd r (_ bv1 64)))))
          """ + f"""(assert (or {f['cf']} {f['sf']} {f['of']}
            (distinct {f['zf']} (= a r))
            (distinct {f['pf']} (= a r))
            (distinct {f['af']} (and (distinct a r) (= ((_ extract 3 0) r) #xf)))))""")
        prove("high-bit signed rounding", word("s") + """
          (assert (bvslt s (_ bv0 64)))
          (assert (distinct
             (bvashr (bvadd s (bvlshr s (_ bv63 64))) (_ bv1 64))
             (bvneg (bvlshr (bvneg s) (_ bv1 64)))))""")

        # N = r^2 + t. A descending estimate y=r+d gives successor
        # r+e. Express floor(e) without division to avoid approximate roots.
        domain = """
          (declare-const r Int) (declare-const t Int)
          (declare-const d Int) (declare-const e Int)
          (assert (and (>= r 1) (<= r 3037000499) (<= 0 t (* 2 r)) (>= d 0)))
          (define-fun y () Int (+ r d))
          (define-fun n () Int (+ (* r r) t))
          (define-fun low () Int (* 2 y e))
          (define-fun err () Int (+ (* d d) t))
          (define-fun exact () Bool (and (<= low err) (< err (+ low (* 2 y)))))
          """
        step = domain + """
          (declare-const q Int)
          (assert (and (<= (* q y) n) (< n (* (+ q 1) y))
                       (<= (* 2 (+ r e)) (+ y q)) (< (+ y q) (* 2 (+ r e 1)))))
          """
        integers("error recurrence", step, "(not exact)")
        integers("last registers", step, """
          (and (= d 0)
            (or (distinct q (+ r (ite (= t (* 2 r)) 2 (ite (>= t r) 1 0))))
                (distinct e (ite (= t (* 2 r)) 1 0))))""")
        integers("one too few terminal bits", step, "(and (= d 0) (= e 1))", "sat")
        exact = domain + "(assert exact)"
        integers("halve a positive error", exact,
                 "(and (> d 0) (or (< e 0) (> (* 2 e) d)))")
        integers("first shifted error", exact,
                 "(and (<= 1 d r) (> (* 4 (- e 1)) r))")
        integers("subsequent squared error", exact,
                 "(and (> d 0) (> (* 2 r (- e 1)) (* (- d 1) (- d 1))))")
        integers("square the convergence denominator", """
          (declare-const x Int) (declare-const y Int)
          (declare-const c Int) (declare-const r Int)
          (assert (and (>= c 1) (> r 0) (>= x 0) (>= y 0)
                       (<= (* c x) r) (<= (* 2 r y) (* x x))))
          """, "(> (* 2 c c y) r)")

        # If the candidate reaches r first we are done. Until then the
        # Newton map is monotone on the two nonterminal estimates a <= b.
        integers("initial estimate never larger", """
          (declare-const p Int) (declare-const q Int) (declare-const n Int)
          (declare-const orig Int) (declare-const fast Int) (declare-const h Int)
          (assert (and (<= 2 p n) (= p (* 2 h)) (<= (* q p) n) (< n (* (+ q 1) p))
                       (<= (* 2 orig) n) (< n (* 2 (+ orig 1)))
                       (<= (* 2 fast) (+ p q)) (< (+ p q) (* 2 (+ fast 1)))))
          """, "(> fast orig)")
        integers("monotone before termination", """
          (declare-const n Int) (declare-const a Int) (declare-const b Int)
          (declare-const qa Int) (declare-const qb Int)
          (assert (and (> n 0) (<= 1 a b) (< n (* a a))
                       (<= (* qa a) n) (< n (* (+ qa 1) a))
                       (<= (* qb b) n) (< n (* (+ qb 1) b))))
          """, "(> (+ a qa) (+ b qb))")
        integers("constant division width", step,
                 "(and (<= y n) (or (> (+ r e) n) (< (+ r e) 1)))")

        # For n with a high bit, write its signed value as -m. A positive
        # divisor y leads to q=-floor(m/y). A nonpositive successor is
        # terminal: zero faults and a negative divisor z either faults by
        # overflow or takes JGE. Both images execute identical instructions.
        high = """
          (declare-const m Int) (declare-const y Int) (declare-const q Int)
          (assert (and (<= 1 m 9223372036854775808)
                       (<= 1 y 9223372036854775807)
                       (<= (* y q) m) (< m (* y (+ q 1)))))
          (define-fun sum () Int (- y q))
          (define-fun trunc ((s Int)) Int (ite (>= s 0) (div s 2) (- (div (- s) 2))))
          """
        integers("negative dividend positive divisor", high, """
          (or (< q 0) (> q 9223372036854775808)
              (<= sum (- 9223372036854775808)) (>= sum 9223372036854775808)
              (> (* 2 (trunc sum)) y) (< (trunc sum) (- 4611686018427387904)))""")
        integers("negative divisor terminal", high, """
          (or (xor (> q 9223372036854775807)
                   (and (= y 1) (= m 9223372036854775808)))
              (and (<= q 9223372036854775807)
                   (or (< (trunc (- sum)) (- y)) (>= (- sum) 9223372036854775808)
                       (<= (- sum) (- 9223372036854775808)))))""")
    finally:
        solver.close()
    return checks


def bounds():
    """Close the interval and termination side conditions using integers."""
    require(ROOT_LIMIT ** 2 < SIGN <= (ROOT_LIMIT + 1) ** 2, "largest root")
    for k in range(1, 63):
        first, last = 1 << k, (2 << k) - 1
        power = 1 << (k // 2 + 1)
        require(2 <= power <= first and power % 2 == 0, "shifted seed order", k)
        require(power ** 2 > last and power <= 2 * isqrt(first), "seed error", k)
    # With E=max(d-1,0), the paired integer inequalities above imply
    # c*E<=r. The first step is calculated entirely by shifts in the patch.
    c = 4
    denominators = [c]
    while c <= ROOT_LIMIT:
        c = 2 * c * c
        denominators.append(c)
    # Now d<=1. One step reaches r, then one DIV tests termination.
    return dict(bsr_intervals=62, denominators=denominators,
                positive_original=((SIGN - 1) // 2).bit_length() + 1,
                positive_shifted=len(denominators) + 1,
                high=((WORD - 1) // 2).bit_length() + 1)


def rx(elf, start, end):
    """Require exactly one file-backed, identity-mapped executable range."""
    loads = [p for p in elf.iter_segments() if p["p_type"] == "PT_LOAD" and
             p["p_vaddr"] < end and p["p_vaddr"] + p["p_memsz"] > start]
    require(len(loads) == 1 and loads[0]["p_flags"] == 5 and
            loads[0]["p_vaddr"] == loads[0]["p_offset"] <= start < end <=
            loads[0]["p_vaddr"] + loads[0]["p_filesz"], "expected RX mapping", hex(start))


def redirect(image, start, end):
    require(image[start] == 0xe9 and image[start + 5:end] == b"\x90" * (end - start - 5),
            "redirect including padding", hex(start))
    return start + 5 + unpack_from("<i", image, start + 1)[0]


def seed_block(base, resume, reg):
    """Independent exact x86 shape for the two seeds and their rejoins."""
    move = {"rdi": "48 89 fa", "rcx": "48 89 ca"}[reg]
    # MOV, TEST, JLE; save RCX, find the shift, compute the first step,
    # restore RCX. On fallback execute only the original SHR.
    head = bytes.fromhex(move + """
      48 85 d2 7e 24 48 89 ce 48 0f bd ca d1 e9 ff c1 b8 01 00 00 00
      48 d3 e0 48 d3 ea 48 01 c2 48 d1 ea 48 89 f1 e9""")
    return (head + pack("<i", resume - (base + 0x2c)) +
            bytes.fromhex("48 d1 ea e9") + pack("<i", resume - (base + 0x34)))


def shape(stock, candidate):
    """Bind each entry, both division paths and both exits to linked bytes."""
    require(sha256(stock).hexdigest() == ORIGINAL, "original ELF identity")
    reference, product = (ELFFile(BytesIO(raw)) for raw in (stock, candidate))
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    a, b = root_flow.START, root_flow.END
    for elf in (reference, product):
        rx(elf, a, b)
    frame = bytearray(stock[a:b])
    redirects = {}
    for name, (reg, guard, *_) in LOOPS.items():
        _, pc, end, hit, miss = build.SITES[name]
        require(end == pc + 6 == hit == miss, "seed extent")
        # Upstream coordinates are unrestricted 64-bit words. Multiplication
        # retains only the low half. The ADD may wrap or set the sign bit.
        x, y = {"root_a": ("rbp", "r10"), "root_b": ("r14", "r8"),
                "root_c": ("rbp", "r8")}[name]
        require(root_flow.take(md, stock, guard-17, f"mov rax, {x}", f"imul rax, {x}",
                               f"mov {reg}, {y}", f"imul {reg}, {y}",
                               f"add {reg}, rax") == guard, "sum of squares", name)
        if stock[pc:end] != candidate[pc:end]:
            dest = redirect(candidate, pc, end)
            block = seed_block(dest, end, reg)
            rx(product, dest, dest + len(block))
            require(candidate[dest:dest + len(block)] == block, "seed bytes", name)
            redirects[pc] = dest
            frame[pc-a:end-a] = candidate[pc:end]
    require(candidate[a:b] == frame, "non-seed change in coordinate frame")
    # The roots feature is a unit in both builders. A partial selection
    # cannot inherit the shape certificate for all three.
    require(len(redirects) in (0, 3), "mixed coordinate seed selection")
    if redirects:
        result = root_flow.verify(md, stock, candidate, reference, product, unwind, build.SITES)
    else:
        result = {"unchanged_frame_bytes": b-a}
    return dict(result, redirects={hex(k): hex(v) for k, v in redirects.items()})


def compare_flags(a, b):
    diff = (a-b) & MASK
    return ((int(bool((a ^ b) & (a ^ diff) & SIGN)) << 11) |
            (int(bool(diff & SIGN)) << 7) | (int(diff == 0) << 6) |
            (int((a & 15) < (b & 15)) << 4) | (int((diff & 255).bit_count() % 2 == 0) << 2) |
            int(a < b))


def terminal(n):
    """Return (divisor, unrounded sum, successor), or None at #DE."""
    if n < SIGN:
        r = isqrt(n)
        total = r + n // r
        return r, total, total // 2
    magnitude, y = WORD - n, n // 2
    for _ in range(64):
        if y == 0 or (y == -1 and magnitude == SIGN):
            return None
        total = y + (magnitude // (-y) if y < 0 else -(magnitude // y))
        new = total // 2 if total >= 0 else -((-total) // 2)
        if new >= y:
            return y & MASK, total & MASK, new & MASK
        y = new
    raise ValueError("unreachable signed tail")


def examples():
    values = {0, 1, 2, 3, MASK, MASK-1, MASK-2, MASK-3, SIGN, SIGN+1}
    for k in range(1, 64):
        n = 1 << k
        values.update((n-1, n, n+1, WORD-n, WORD-n+1))
        if n < SIGN:
            r = isqrt(n)
            values.update((r*r - 1, r*r, r*r + 1, r*(r+1), (r+1)**2-1))
    for r in (15, 31, 255, 256, 65535, 65536, 100000, ROOT_LIMIT):
        values.update((r*r-1, r*r, r*r+1, r*(r+1)-1, r*(r+1), (r+1)**2-1))
    return sorted(values)


class Run:
    """Execute from the native guard until the intact TEST or the fault."""

    def __init__(self, image, site, *, iteration_pc=None):
        g = blocks.Guest(image)
        self.vm = g.uc
        _, self.entry, _, self.wide, header, self.end = LOOPS[site]
        if iteration_pc is not None:
            header = iteration_pc
        self.vm.ctl_set_exits([blocks.B + self.end])
        self.vm.hook_add(uc.UC_HOOK_INTR, self.trap)
        self.vm.hook_add(uc.UC_HOOK_CODE, self.step,
                         begin=blocks.B+header, end=blocks.B+header)
        self.vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.access)
        self.clean = self.vm.context_save()

    def trap(self, vm, number, _):
        self.faults.append(number)
        vm.emu_stop()

    def step(self, *_):
        self.iterations += 1

    def access(self, vm, kind, address, size, value, _):
        self.data.append((kind, address, size))
        vm.emu_stop()

    def run(self, state):
        # Reset Unicorn's exception state as well. Otherwise a second
        # independent #DE can be delivered as a nested double fault.
        self.vm.context_restore(self.clean)
        self.iterations, self.data, self.faults = 0, [], []
        for k, v in state.items():
            self.vm.reg_write(blocks.REG[k], v)
        self.vm.emu_start(blocks.B + self.entry, 0, count=2048)
        observed = {k: self.vm.reg_read(reg) for k, reg in blocks.REG.items()}
        require(not self.data, "unexpected data access", self.data)
        require(self.faults in ([], [0]), "unexpected exception", self.faults)
        require(observed["rip"] - blocks.B == (self.wide+5 if self.faults else self.end),
                "unexpected exit", observed["rip"])
        return observed


def vectors(stock, candidate, *, iteration_pcs=None):
    results = {}
    for site, (reg, *_) in LOOPS.items():
        gen = Random(27144646)
        pc = iteration_pcs[site] if iteration_pcs is not None else None
        runners = [Run(stock, site), Run(candidate, site, iteration_pc=pc)]
        n_faults = fewer = 0
        peaks = [0, 0]
        for n in examples():
            state = blocks.registers(gen)
            state[reg] = n
            state["eflags"] |= gen.getrandbits(16) & (STATUS | 0x400)
            a, b = [runner.run(state) for runner in runners]
            require(a == b, "root exit state", site, n)
            counts = [runner.iterations for runner in runners]
            require(counts[1] <= counts[0], "more divisions", site, n, counts)
            require(n < SIGN or counts[0] == counts[1] <= 64, "signed fallback", site, n)
            if n < SIGN:
                peaks = [max(old, new) for old, new in zip(peaks, counts)]
                fewer += int(counts[1] < counts[0])
            special = "rbx" if site == "root_a" else "r10"
            expected = state | {special: 0xb504f333}
            if site == "root_c":
                expected["r11"] = blocks.B + 0x3af7618
            if n < 2:
                expected["rsi"] = n
                status = compare_flags(n, 2)
            elif (answer := terminal(n)) is None:
                n_faults += 1
                require(runners[0].faults == [0] and b["rsi"] in (0, MASK),
                        "missing divide exception", site, n)
                continue
            else:
                expected["rsi"], expected["rax"], expected["rdx"] = answer
                status = compare_flags(expected["rdx"], expected["rsi"])
            expected["eflags"] = (state["eflags"] & ~STATUS) | status
            require(a == expected | {"rip": blocks.B + runners[0].end},
                    "independent arithmetic or preserved register", site, n)
        results[site] = dict(inputs=len(examples()), divide_exceptions=n_faults,
                             reduced_divisions=fewer, positive_maximum_seen=peaks)
    return results


def verify(stock, candidate):
    structure = shape(stock, candidate)
    return dict(structure=structure, proofs=induction(), division_bounds=bounds(),
                differential=vectors(stock, candidate))
