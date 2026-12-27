"""Independent bit-vector lift of the split-width seed and four loop cuts."""
from . import bridge_paths as bridge, fixed_predicates as smt, register_paths as paths
from . import split_seed as arithmetic
from .register_machine import (Arena, State, code_at, compare, conjunction, disjunction,
                               inv, mismatches, sign, summary, walk, word)
from .root_flow import LOOPS, require


class Registers(bridge.Registers):
    def copy(self):
        return Registers(dict(self.gpr), dict(self.flags), self.shift)

    def condition(self, op):
        if op in ("jle","jg"):
            require("zf" in self.flags, "undefined signed zero")
            le = disjunction(self.flags["zf"], super().condition("jl"))
            return le if op=="jle" else inv(le)
        return super().condition(op)

    def execute(self, arena, op):
        key = op.mnemonic, op.op_str
        if key == ("bsr", "rcx, rdx"):
            value = self.gpr["rdx"]
            result = "rcx"
            for k in range(64):
                bit = f"(= {smt.extract(value, 1, k)} #b1)"
                result = arena.bind(f"(ite {bit} {word(k)} {result})")
            self.put(arena, "rcx", result)
        elif key == ("shl", "eax, cl"):
            shift = f"(bvand {self.reg('ecx')} {word(31, 32)})"
            self.put(arena, "eax", f"(bvshl {self.reg('eax')} {shift})")
        elif key == ("mul", "rdx"):
            a, b = self.gpr["rax"], self.gpr["rdx"]
            product = arena.bind(f"(bvmul ((_ zero_extend 64) {a}) ((_ zero_extend 64) {b}))", 128)
            self.put(arena, "rax", smt.extract(product, 64))
            self.put(arena, "rdx", smt.extract(product, 64, 64))
        elif key == ("adc", "rdx, 0"):
            require("cf" in self.flags, "unknown rounding carry")
            bit = f"(ite {self.flags['cf']} {word(1)} {word(0)})"
            self.put(arena, "rdx", f"(bvadd {self.gpr['rdx']} {bit})")
        else:
            return super().execute(arena, op)
        self.flags = {}
        self.shift = None


def entry_state(site, delayed):
    s = paths.initial_registers(site, delayed)
    return Registers(s.gpr, s.flags)


def first_exit(site, *, uniform=False, guarded=False):
    n = LOOPS[site][0]
    trivial = f"(bvult {n} {word(2)})"
    result = entry_state(site, False)
    result.gpr["rsi"] = n
    result.flags = compare(n, word(2))
    if site != "root_a" and not (uniform or guarded):
        return trivial, result
    def choose(a, b):
        return f"(ite {trivial} {a} {b})"
    root = f"(bvadd (bvlshr {n} {word(2)}) {word(1)})"
    amount = f"(bvlshr (bvadd (bvmul {n} {word(3)}) {word(24)}) {word(3)})"
    z = f"(bvlshr {amount} {word(1)})"
    result.gpr.update(rsi=choose(n, root), rax=choose("rax", amount), rdx=choose("rdx", z))
    flags = compare(z, root)
    result.flags = {k: choose(v, flags[k]) for k, v in result.flags.items()}
    return f"(bvult {n} {word(6 if uniform else 8)})", result


def divider(site, which, y):
    if which == "cached":
        value = bridge.external_state(site, y)
        return Registers(value.gpr, value.flags)
    # For n < 2^32 the zero-extended low word is n itself.
    value = entry_state(site, True)
    value.gpr.update(rsi=y, rax=LOOPS[site][0], rdx=word(0))
    value.flags = {}
    return value


def estimates(arena, n, *, uniform=False, guarded=False):
    def below(x):
        return f"(bvult {n} {word(x)})"
    # The nearest support switches at powers of two with odd exponents.
    c = word(0)
    for k in range(1, 32 if uniform or guarded else 17):
        c = arena.bind(f"(ite {below(1 << (2*k-1))} {c} {word(k)})")
    near = f"(bvadd (bvlshr {n} (bvadd {c} {word(1)})) (bvshl {word(1)} (bvsub {c} {word(1)})))"
    old = bridge.estimate(arena, n)
    linear = f"(bvadd (bvlshr {n} {word(32)}) {word(1<<30)})"
    p = arithmetic.P
    product = f"(bvmul ((_ zero_extend 64) {n}) {word(p, 128)})"
    high = f"(bvadd {smt.extract(product, 64, 64)} {word(p//2)})"
    upper = f"(ite {below(arithmetic.SWITCH)} {linear} {high})"
    cached = f"(ite {below(arithmetic.TOP)} {old} {upper})"
    low = below(arithmetic.WORD)
    if guarded:
        product = f"(bvmul {n} (bvsub {word(99)} {n}))"
        tiny = f"(bvlshr (bvadd {word(728)} {product}) {word(9)})"
        narrow = f"(ite {below(32)} {tiny} {near})"
        upper_seed = f"(ite {below(arithmetic.TOP)} {near} {upper})"
        high_word = inv(below(arithmetic.WIDE))
        return dict(narrow=(low, narrow), wide=(high_word, upper_seed),
                    cached=(inv(disjunction(low, high_word)), old))
    wide = conjunction(inv(below(arithmetic.WIDE)), below(arithmetic.TOP))
    return dict(narrow=(low, near), wide=(wide, near if uniform else old),
                cached=(inv(disjunction(low, wide)), cached))


def guarded_step(arena, code, source, entry, signed_pc, cold, cases, z, *, alias=None):
    """Distinguish two proven reentries at the same native IDIV address."""
    if alias is not None:
        cases = cases | {alias:cases[signed_pc]}
    actions = walk(arena, code, source, cases, entry)
    wrong, lengths = [], {}
    positive = f"(bvsgt {z} {word(0)})"
    bad = disjunction(f"(= {z} {word(0)})", f"(= {z} {word(-1)})")
    arena.check("positive_retry_safe", conjunction(positive, bad))
    for p in actions:
        guard, state = cases[p.stop]
        fallback = cold in p.trace
        name = "cold" if fallback else "hot"
        if p.stop in (signed_pc,alias):
            require(alias is None or (p.stop==signed_pc)==fallback, "wrong signed retry address")
            # A positive next divisor excludes zero and MIN / -1. Only
            # then may the comparison flags die at a guaranteed success.
            guard = conjunction(guard, inv(positive) if fallback else positive)
            if not fallback:
                state = state.copy()
                state.flags = {}
                state.shift = None
            name += "_retry"
        else:
            name += "_exit"
        lengths.setdefault(name, []).append(len(p.trace))
        wrong.append(conjunction(p.condition, inv(conjunction(guard, p.state.equals(state)))))
    wrong.append(inv(disjunction(*(p.condition for p in actions))))
    arena.check("signed", disjunction(*wrong))
    # Each hot retry executes fewer instructions than stock. At most
    # one nonpositive retry is possible before the final exit or #DE.
    require(max(lengths["hot_retry"]) <= 14 and max(lengths["hot_exit"]) <= 7 and
            max(lengths["cold_retry"]) <= 15 and max(lengths["cold_exit"]) <= 9,
            "signed transition costs")
    return dict(**summary(actions), lengths=lengths)


def exact_terminal(arena,site,n):
    """Independent integer thresholds on 8..31 for r and floor(2 sqrt(n+1))."""
    def ladder(initial,cuts):
        value = word(initial)
        for i,cut in enumerate(cuts,initial+1):
            value = arena.bind(f"(ite (bvuge {n} {word(cut)}) {word(i)} {value})")
        return value
    r = ladder(2,(9,16,25))
    s = ladder(6,(12,15,20,24,30))
    z = arena.bind(f"(bvlshr {s} {word(1)})")
    result = entry_state(site,False)
    result.gpr.update(rsi=r,rax=s,rdx=z)
    result.flags = compare(z,r)
    return result


def root(image, site, row, *, negative=False, uniform=False, guarded=False, full_inputs=(),
         exact_small=False):
    require(not (uniform and guarded), "mixed root profiles")
    code, signed = paths.root_code(image, site)
    signed_pc, = signed
    first = row["start"]
    code.update(code_at(image, (first, first+row["size"])))
    alias = None
    if "signed_retry" in row:
        p = row["signed_retry"]
        extra = code_at(image,(p,p+27))
        alias = p+8
        local = (site=="root_c" and row["positions"].get("retry_c")==p and
                 first<=p and p+27<=first+row["size"] and
                 all(pc in code and code[pc].bytes==op.bytes for pc,op in extra.items()))
        require(guarded and (local or site in ("root_a","root_b") and code.keys().isdisjoint(extra))
                and (extra[alias].mnemonic,extra[alias].op_str)==("idiv","rsi"),"signed loop layout")
        if not local:
            code.update(extra)
    if "direct_tiny" in row:
        p = row["direct_tiny"]
        extra = code_at(image,(p,p+30))
        require(guarded and site=="root_b" and code.keys().isdisjoint(extra) and
                extra[p+25].mnemonic=="jmp","tiny continuation layout")
        code.update(extra)
    n, guard, _, _, _, end = LOOPS[site]
    reports = {}
    with Arena() as arena:
        def verify(name, source, entry, cases, domain="true", *, mutant=False):
            actions = walk(arena, code, source, cases, entry)
            arena.check(name, conjunction(domain, mismatches(actions, cases)), "sat" if mutant else "unsat")
            reports[name] = summary(actions)

        direct, trivial = first_exit(site, uniform=uniform, guarded=guarded)
        positive = conjunction(inv(sign(n)), f"(bvuge {n} {word(8)})")
        inline = inv(disjunction(direct, positive))
        half = f"(bvlshr {n} {word(1)})"
        small = f"(bvadd (bvlshr {n} {word(2)}) {word(1)})"
        y = f"(ite {sign(n)} {half} {small})"
        arena.check("first_safe", conjunction(inline, f"(bvsle {y} {word(0)})"))
        fast = entry_state(site, True)
        # The late-shift dispatch transports n instead of floor(n/2).
        # The initial and estimate queries separately prove both sides.
        fast.gpr["rsi"] = n if site in full_inputs else half
        fast.flags = {}
        cases = paths.divisor_cases(site, signed, False, inline, y, first=True)
        if uniform and site != "root_a":
            # The synthetic first step for 6 or 7 passes the original
            # constant assignment before the first actual IDIV. Negative
            # words reach IDIV directly, still carrying arbitrary R10.
            cases[signed_pc][1].gpr["r10"] = f"(ite {sign(n)} r10 {word(paths.K)})"
        cases[first], cases[end] = (positive, fast), (direct, trivial)
        if alias is not None:
            # A positive input might reach the sum block via tiny. It
            # cannot continue into the new loop, even on its first pass.
            cases[alias] = "false",fast
        entry = State.entry()
        verify("initial", guard, Registers(entry.gpr, entry.flags), cases)

        expected = estimates(arena, n, uniform=uniform, guarded=guarded)
        if exact_small:
            require(guarded,"direct terminal outside guarded profile")
            small = f"(bvult {n} {word(32)})"
            valid,seed = expected["narrow"]
            expected["narrow"] = conjunction(valid,inv(small)),seed
        cases = {row[k]: (guard, divider(site, k, seed)) for k, (guard, seed) in expected.items()}
        if exact_small:
            cases[end] = small,exact_terminal(arena,site,n)
        bsr = {pc for pc, op in code.items() if op.mnemonic == "bsr"}
        shortest = walk(arena, code, first, bsr | set(cases), fast)
        require(len(bsr) == 2 and {path.stop for path in shortest if path.stop in bsr} == bsr,
                "missing power path")
        zero = disjunction(*(conjunction(p.condition, f"(= {p.state.gpr['rdx']} {word(0)})")
                             for p in shortest if p.stop in bsr))
        arena.check("bsr_nonzero", conjunction(positive, zero))
        verify("estimate", first, fast, cases, positive, mutant=negative)

        amount = arena.bind("(bvadd rax rsi)")
        z = arena.bind(f"(bvashr (bvadd {amount} (bvlshr {amount} {word(63)})) {word(1)})")
        done = f"(bvsge {z} rsi)"
        result = entry_state(site, False)
        result.gpr.update(rax=amount, rdx=z)
        result.flags = compare(z, "rsi")
        cases = paths.divisor_cases(site, signed, False, inv(done), z, first=False)
        cases[end] = done, result
        entry = entry_state(site, True)
        entry.flags = {}
        after = signed_pc+code[signed_pc].size
        if guarded:
            reports["signed"] = guarded_step(arena, code, after, entry, signed_pc,
                                               row["positions"]["cold"], cases, z,alias=alias)
        else:
            verify("signed", after, entry, cases)

        if alias is not None:
            # Arbitrary negative dividend, strictly positive divisor and
            # any non-positive successful quotient, including INT64_MIN.
            domain = conjunction(sign(n),f"(bvsgt rsi {word(0)})",f"(bvsle rax {word(0)})")
            arena.check("strict_descent",conjunction(domain,done))
            safe = f"(bvsgt {z} {word(0)})"
            cold_state = cases[signed_pc][1]
            hot_state = cold_state.copy()
            hot_state.flags = {}
            hot_state.shift = None
            next_cases = {alias:(safe,hot_state), signed_pc:(inv(safe),cold_state), end:("false",result)}
            issued = entry_state(site,False)
            issued.flags = {}
            verify("positive_retry",alias+code[alias].size,issued,next_cases,domain)

        # y and q fit 32 bits for all three positive paths. An arbitrary
        # remainder is safe even in the original signed IDIV form.
        width = conjunction(f"(bvult rax {word(1 << 32)})", f"(bvult rsi {word(1 << 32)})")
        z = arena.bind(f"(bvlshr {amount} {word(1)})")
        done = f"(bvuge {z} rsi)"
        result.gpr["rdx"] = z
        result.flags = compare(z, "rsi")
        for kind, (valid, _) in expected.items():
            pc = row[kind]
            cases = {pc: (inv(done), divider(site, kind, z)), end: (done, result)}
            entry = divider(site, kind, "rsi")
            entry.gpr.update(rax="rax", rdx="rdx")
            verify(kind, pc+code[pc].size, entry, cases, conjunction(positive, valid, width))
        return dict(checks=arena.answers, paths=reports)


def verify(raw, image, details, *, uniform=False, guarded=False, full_inputs=(), exact_small=False):
    require(not full_inputs or guarded and set(full_inputs) <= set(LOOPS),"whole input cut")
    result = dict(stock={}, final={}, negative={})
    mutant = bytearray(image)
    for site in LOOPS:
        row = details[site]
        result["stock"][site] = paths.root(raw, site, stock=True)
        result["final"][site] = root(image,site,row,uniform=uniform,guarded=guarded,
                                     full_inputs=full_inputs,exact_small=exact_small)
        pc = row["positions"]["cap"]
        require(mutant[pc] == 0xb8, "expected MOV EAX,p")
        mutant[pc+1] ^= 1
        changed = root(mutant, site, row, negative=True, uniform=uniform, guarded=guarded,
                       full_inputs=full_inputs,exact_small=exact_small)
        result["negative"][site] = dict(pc=hex(pc+1), delta=1, **changed["checks"]["estimate"])
        mutant[pc+1] ^= 1
    require(mutant == image, "uncleared mutation")
    return result
