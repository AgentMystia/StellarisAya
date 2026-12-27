"""Classify every signed input and check Wave's exact register transfers."""
from io import BytesIO
from math import isqrt

from capstone import CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

from patcher import unwind
from verification import band_paths as bp, inplace_closure, serial_vectors
from verification.register_machine import (Arena, DIS, State, code_at, conjunction, extend, inv,
                                           mismatches, smt, summary, walk, word)
from verification.root_flow import require
from . import band_trig as math, band_trig_check as previous
from . import trig_wave as wave


LIMIT = 3037000499
SQUARE_LAST = (LIMIT+1)*math.SCALE-1
INNER = isqrt(SQUARE_LAST)
POP = 0x349230e
SELECT = wave.START+49
HOT = wave.START+62
BLOCK = "1fc6ba7d84eabec0c77613db43d9442d71f1716a64678ee1aed4758bdd3af394"


def arithmetic():
    # R14 is the unsigned wrapped sum x+LIMIT. The fallthrough arm of
    # CMP R14,R11 has exactly -LIMIT <= signed(x) <= LIMIT.
    require(2*LIMIT+1 == 0x16a09e667 and LIMIT == 0xb504f333 and
            LIMIT**2 < math.SIGN <= (LIMIT+1)**2, "signed square")
    require(INNER == 17426991 and INNER**2 <= SQUARE_LAST < (INNER+1)**2 and
            SQUARE_LAST == 0x11436ad99387f and INNER*LIMIT < math.SIGN, "cube threshold")
    scaled = math.bounds()
    max_result = scaled["products"][-1] // math.SCALE
    require(math.QUARTER < INNER and LIMIT + max_result < math.WORD and max_result < LIMIT,
            "truncated positive product or alternate dispatch")
    paths = dict(unchanged=math.MOD-(2*LIMIT+1), large_square=2*(LIMIT-INNER),
                 general=2*INNER-math.QUARTER, direct=math.QUARTER+1)
    require(sum(paths.values()) == math.MOD, "missing angle")
    return dict(paths=paths, old_square=math.division_lemma(math.SQUARE, 3125, 71, LIMIT**2 >> 5),
                new_square=math.division_lemma(math.PRODUCT, math.SCALE, 78, LIMIT**2),
                cube=math.division_lemma(math.PRODUCT, math.SCALE, 78, INNER*LIMIT),
                positive=scaled, largest_square=LIMIT**2, inner=INNER, threshold=SQUARE_LAST)


def changed(block):
    ops = list(DIS.disasm(block, wave.START))
    require(len(block) == sum(op.size for op in ops) == wave.STOP-wave.START and
            all(not any(op.prefix) and not any(a.type == X86_OP_MEM for a in op.operands)
                for op in ops), "unexpected memory or instruction prefix")
    return {op.address: op for op in ops}


def shape(block):
    code = changed(block)
    wanted = (
        "mov rax, r8", "imul r8", "imul r10", "shr rdx, 0xe", "mov rsi, rdx", "cmp rsi, rbx",
        f"ja {wave.SECOND:#x}", "imul rsi, r8", "mov rax, rsi", "imul r10", "mov r9, rdx",
        "sar r9, 0xe", "shr rdx, 0x3f", "add r9, rdx", f"cmp r8, {math.QUARTER:#x}",
        f"ja {wave.FOURTH:#x}", "mov rax, r9", "imul r8", "imul r10", "shr rdx, 0xe",
        "add ebx, edx", "xchg edx, eax", "imul r8", "imul r10", "shr rdx, 0xe", "mov edi, edx",
        f"jmp {wave.EXIT:#x}")
    require(tuple(op.mnemonic+" "+op.op_str for op in code.values()) == wanted and
            code[SELECT].mnemonic == "cmp" and code[HOT].mnemonic == "mov", "Wave operands")
    return code


def dead_values(raw, at):
    """Follow every branch until the differing temporaries are killed.

    Flags count as live until an operation defining all six status bits.
    Require the complete state to have rejoined before the first POP.
    """
    body = code_at(raw, (wave.SECOND, POP))
    queue = [(at, frozenset(("rax", "rcx", "rdx", "rflags")))]
    visited = set()
    joins = set()
    allowed = {"cmp", "mov", "movabs", "lea", "add", "sub", "imul", "shr", "sar",
               "cmovg", "cmovge", "cmovl", "jae", "jb", "jmp"}
    while queue:
        pc, pending = queue.pop()
        if not pending:
            joins.add(pc)
            continue
        if (pc, pending) in visited:
            continue
        visited.add((pc, pending))
        op = body[pc]
        require(op.mnemonic in allowed and not any(op.prefix), "unexpected live operation", hex(pc))
        require(op.mnemonic == "lea" or not any(a.type == X86_OP_MEM for a in op.operands),
                "unreconciled values at access", hex(pc))
        reads, writes = ({op.reg_name(r) for r in regs} for regs in op.regs_access())
        if op.mnemonic.startswith("cmov"):
            reads.add(op.reg_name(op.operands[0].reg))
        require(pending.isdisjoint(reads), "live difference", hex(pc), pending & reads)
        if op.mnemonic not in ("cmp", "add", "sub"):
            writes.discard("rflags")
        remaining = pending - writes
        if op.group(CS_GRP_JUMP):
            dest = op.operands[0]
            require(dest.type == X86_OP_IMM and pc < dest.imm < POP, "continuation edge")
            queue.append((dest.imm, remaining))
        if op.mnemonic != "jmp":
            queue.append((pc+op.size, remaining))
    require(joins and max(joins) <= POP, "late join")
    return dict(states=len(visited), all_equal_at=sorted(hex(v) for v in joins))


def product(a, b):
    full = f"(bvmul ((_ sign_extend 64) {a}) ((_ sign_extend 64) {b}))"
    return smt.extract(full, 64), smt.extract(full, 64, 64)


class WaveState(bp.Registers):
    def copy(self):
        return WaveState(dict(self.gpr), dict(self.flags), self.shift)

    def condition(self, op):
        if op == "ja":
            return inv(super().condition("jbe"))
        return super().condition(op)

    def execute(self, arena, op):
        args = op.operands
        if op.mnemonic == "imul" and len(args) == 1:
            src = args[0]
            require(src.type == X86_OP_REG and src.size == 8, "implicit product width")
            lo, hi = product(self.reg("rax"), self.reg(op.reg_name(src.reg)))
            self.put(arena, "rax", lo)
            self.put(arena, "rdx", hi)
            self.flags = {}
            self.shift = None
            return
        if op.mnemonic == "xchg":
            require(op.op_str == "edx, eax", "unexpected exchange")
            a, b = self.reg("eax"), self.reg("edx")
            self.put(arena, "edx", a)
            self.put(arena, "eax", b)
            return
        super().execute(arena, op)


def initial(**values):
    return WaveState(State.entry().gpr | values, {})


def symbolic(block, negative=None):
    """Bit-level cuts use unconstrained 64-bit operands, including the cold branches."""
    paths = {}
    code = changed(block)

    def shr(x, k):
        return f"(bvlshr {x} {word(k)})"

    def widen(x):
        return extend(smt.extract(x, 32), 32)

    with Arena() as arena:
        wrapped = bp.plus("r8", word(LIMIT))
        inside = conjunction(f"(bvsle {word(-LIMIT)} r8)", f"(bvsle r8 {word(LIMIT)})")
        arena.check("guard", f"(xor {bp.lt(wrapped, word(2*LIMIT+1))} {inside})")

        def step(label, pc, targets):
            runs = walk(arena, code, pc, set(targets), initial())
            paths[label] = summary(runs)
            arena.check(label, mismatches(runs, targets), "sat" if label == negative else "unsat")

        # All named register values at cut points are the initial symbols
        # for that subproblem. A signed IMUL's high and low words are distinct.
        low, _ = product("r8", "r8")
        ax, hi = product(low, "r10")
        b = shr(hi, 14)
        step("square", wave.START, {wave.START+16: ("true", initial(rax=ax, rdx=b, rsi=b))})
        large = bp.lt("rbx", "rsi")
        bx = "(bvmul rsi r8)"
        ax, high = product(bx, "r10")
        sign = shr(high, 63)
        c = bp.plus(f"(bvashr {high} {word(14)})", sign)
        step("cube", wave.START+16, {wave.SECOND: (large, initial()),
              SELECT: (inv(large), initial(rsi=bx, rax=ax, rdx=sign, r9=c))})
        active = bp.le("r8", word(math.QUARTER))
        step("select", SELECT, {wave.FOURTH: (inv(active), initial()), HOT: (active, initial())})
        low, _ = product("r9", "r8")
        ax, hi = product(low, "r10")
        d = shr(hi, 14)
        state = initial(rax=widen(d), rbx=widen(bp.plus("rbx", d)), rdx=widen(ax))
        step("fourth", HOT, {wave.START+78: ("true", state)})
        low, _ = product("rax", "r8")
        ax, hi = product(low, "r10")
        e = shr(hi, 14)
        step("fifth", wave.START+78, {wave.EXIT: ("true", initial(rax=ax, rdi=widen(e), rdx=e))})
        return {"queries": arena.answers, "paths": paths}


def projection(raw, block):
    previous.fold(raw, False)
    previous.fold(raw, True)
    previous.wave(raw)
    code = shape(block)
    require(wave.sha(block) == BLOCK, "different fixture")
    lo, hi = wave.START, wave.STOP
    elf = ELFFile(BytesIO(raw))
    base, parser = unwind._info(elf)
    fde = parser._parse_entry_at(dict(unwind.index(elf))[wave.ENTRY]-base)
    state = unwind._state(fde, lo)
    require(fde["initial_location"] == wave.ENTRY and wave.ENTRY+fde["address_range"] == wave.END
            and all(unwind._state(fde, pc) == state for pc in range(lo, POP+1)),
            "different frame rules")
    spans = {"wave": ("wave", lo, hi, 0, 0)}
    require(__debug__, "requires ordinary assertion checking")
    edges = inplace_closure.frames(raw, spans)
    guarded = {"whole_prefix": ("wave", wave.ENTRY, hi, 0, 0)}
    direct = serial_vectors.incoming(raw, {}, other=guarded)
    references = inplace_closure.data_references(raw, guarded)
    for op in code_at(raw, (wave.ENTRY, wave.END)).values():
        if op.group(CS_GRP_JUMP):
            require(op.operands[0].type == X86_OP_IMM and not wave.ENTRY < op.operands[0].imm < hi,
                    "guard bypass", hex(op.address))
    live = {hex(at): dead_values(raw, at) for at in (wave.SECOND, wave.FOURTH, wave.EXIT)}
    return dict(edges=edges, direct=direct, references=references, live=live,
                cfa=state[0], capacity=hi-lo, instructions=len(code))
