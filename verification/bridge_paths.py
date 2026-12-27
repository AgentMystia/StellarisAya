"""Lift the deployed branch, seed and both division transitions to bit vectors."""
from . import fixed_predicates as smt, register_paths as paths
from .register_machine import (Arena, State, code_at, compare, conjunction, disjunction,
                               extend, inv, mismatches, sign, summary, walk, word)
from .root_flow import LOOPS, require


class Registers(State):
    def copy(self):
        return Registers(dict(self.gpr), dict(self.flags), self.shift)

    def condition(self, op):
        if op in ("jae", "jl"):
            return inv(super().condition("jb" if op == "jae" else "jge"))
        return super().condition(op)

    def execute(self, arena, i):
        # These three full operand forms are the only additions to the
        # shared register machine. None has a live output flag here.
        if (i.mnemonic, i.op_str) == ("bsr", "rax, rdx"):
            value = self.reg("rdx")
            # Highest set bit wins. Even on zero use an arbitrary result
            # and check explicitly that the operand cannot be zero.
            result = "rax"
            for k in range(64):
                test = f"(= {smt.extract(value, 1, k)} #b1)"
                result = arena.bind(f"(ite {test} {word(k)} {result})")
            self.put(arena, "rax", result)
        elif (i.mnemonic, i.op_str) == ("shr", "rdx, cl"):
            count = f"(bvand {self.reg('rcx')} {word(63)})"
            self.put(arena, "rdx", f"(bvlshr {self.reg('rdx')} {count})")
        elif (i.mnemonic, i.op_str) == ("bts", "edx, eax"):
            count = f"(bvand {self.reg('eax')} {word(31, 32)})"
            bit = f"(bvshl {word(1, 32)} {count})"
            self.put(arena, "edx", f"(bvor {self.reg('edx')} {bit})")
        else:
            return super().execute(arena, i)
        self.flags = {}
        self.shift = None


def start_state(site, delayed):
    data = paths.initial_registers(site, delayed)
    return Registers(data.gpr, data.flags)


def external_state(site, y):
    n = LOOPS[site][0]
    high = f"(bvlshr {n} {word(32)})"
    state = start_state(site, True)
    state.gpr["rbx" if site == "root_a" else "r10"] = high
    state.gpr.update(rax=extend(smt.extract(n, 32), 32), rdx=high, rsi=y)
    state.flags = {}
    return state


def estimate(arena, n):
    """Independent floor(log_4(n)) from 31 disjoint threshold crossings."""
    h = word(0)
    for k in range(1, 32):
        h = arena.bind(f"(ite (bvuge {n} {word(1 << (2*k))}) {word(k)} {h})")
    power = f"(bvadd (bvlshr {n} (bvadd {h} {word(2)})) (bvshl {word(1)} {h}))"
    linear = f"(bvadd (bvlshr {n} {word(18)}) {word(65536)})"
    tangent = f"(bvadd (bvlshr (bvmul {n} {word(175921861)}) {word(45)}) {word(50000)})"
    middle = conjunction(f"(bvuge {n} {word(1<<33)})", f"(bvult {n} {word(3<<32)})")
    fixed = conjunction(f"(bvuge {n} {word(1<<32)})", f"(bvult {n} {word(8<<32)})")
    return f"(ite {middle} {tangent} (ite {fixed} {linear} {power}))"


def root(image, site, row, *, negative=False):
    code, divisions = paths.root_code(image, site)
    signed, = divisions
    first, unsigned = row["start"], row["short"]
    code.update(code_at(image, (first, first+row["size"])))
    require(code[unsigned].mnemonic == "div" and code[unsigned].op_str == "esi", "DIV operands")
    n, start, _, _, _, end = LOOPS[site]
    reports = {}
    with Arena() as arena:
        def verify(name, source, entry, cases, domain="true", *, mutant=False):
            actions = walk(arena, code, source, cases, entry)
            arena.check(name, conjunction(domain, mismatches(actions, cases)), "sat" if mutant else "unsat")
            reports[name] = summary(actions)

        # First classify every 64-bit input. A high-bit input always
        # reaches the same signed divider as the original program.
        tiny = f"(bvult {n} {word(2)})"
        valid = conjunction(inv(sign(n)), f"(bvuge {n} {word(8)})")
        old = conjunction(inv(tiny), inv(valid))
        half = f"(bvlshr {n} {word(1)})"
        small = f"(bvadd (bvlshr {n} {word(2)}) {word(1)})"
        y = f"(ite {sign(n)} {half} {small})"
        bad = disjunction(f"(= {y} {word(0)})",
                          conjunction(f"(= {n} {word(1<<63)})", f"(= {y} {word(-1)})"))
        arena.check("first_safe", conjunction(old, bad))
        fast = start_state(site, True)
        fast.gpr["rsi"] = half
        fast.flags = {}
        trivial = start_state(site, False)
        trivial.gpr["rsi"] = n
        trivial.flags = compare(n, word(2))
        cases = paths.divisor_cases(site, divisions, False, old, y, first=True)
        cases[first] = valid, fast
        cases[end] = tiny, trivial
        entry = State.entry()
        verify("initial", start, Registers(entry.gpr, entry.flags), cases)

        # Check the widened product, shifts, temporary high word, restored
        # RCX and final EDX:EAX concatenation against the closed formula.
        power = row["positions"]["power"]
        power_entry = walk(arena, code, first, {power, unsigned}, fast)
        bsr_zero = [conjunction(p.condition, f"(= {p.state.gpr['rdx']} {word(0)})")
                    for p in power_entry if p.stop == power]
        require(len(bsr_zero) == 2, "power path coverage")
        arena.check("bsr_nonzero", conjunction(valid, disjunction(*bsr_zero)))
        expected = estimate(arena, n)
        verify("estimate", first, fast, {unsigned: ("true", external_state(site, expected))},
               valid, mutant=negative)

        # Signed continuation with arbitrary input, quotient and remainder.
        amount = arena.bind("(bvadd rax rsi)")
        correction = f"(bvlshr {amount} {word(63)})"
        z = arena.bind(f"(bvashr (bvadd {amount} {correction}) {word(1)})")
        done = f"(bvsge {z} rsi)"
        result = start_state(site, False)
        result.gpr.update(rax=amount, rdx=z)
        result.flags = compare(z, "rsi")
        cases = paths.divisor_cases(site, divisions, False, inv(done), z, first=False)
        cases[end] = done, result
        entry = start_state(site, True)
        entry.flags = {}
        verify("idiv", signed+code[signed].size, entry, cases)

        # Successful unsigned DIV zero-extends EAX and EDX. Even an
        # arbitrary 64-bit remainder is harmless because it is overwritten.
        width = conjunction(f"(bvult rax {word(1 << 32)})", f"(bvult rsi {word(1 << 32)})")
        z = arena.bind(f"(bvlshr {amount} {word(1)})")
        done = f"(bvuge {z} rsi)"
        result.gpr["rdx"] = z
        result.flags = compare(z, "rsi")
        cases = {unsigned: (inv(done), external_state(site, z)), end: (done, result)}
        entry = external_state(site, "rsi")
        entry.gpr.update(rax="rax", rdx="rdx")
        verify("div", unsigned+code[unsigned].size, entry, cases, conjunction(valid, width))
        return dict(checks=arena.answers, paths=reports)


def verify(raw, image, details):
    records = dict(stock={}, final={}, negative={})
    mutant = bytearray(image)
    for site in LOOPS:
        row = details[site]
        records["stock"][site] = paths.root(raw, site, stock=True)
        records["final"][site] = root(image, site, row)
        instruction, = [i for i in code_at(image, (row["start"], row["start"]+row["size"])).values()
                        if i.mnemonic == "shr" and i.op_str == "rsi, 0x1f"]
        address = instruction.address+instruction.imm_offset
        mutant[address] ^= 1
        error = root(mutant, site, row, negative=True)["checks"]["estimate"]
        records["negative"][site] = dict(pc=hex(address), delta=1, **error)
        mutant[address] ^= 1
    require(mutant == image, "uncleared mutation")
    return records
