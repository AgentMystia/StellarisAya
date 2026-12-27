"""Refine the three in-place linear integer-root loops of Linux 27144646."""
from hashlib import sha256
from io import BytesIO
from random import Random

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, inplace, unwind
from . import blocks, fixed_predicates, mutation_refinement_roots as roots
from .root_flow import START, END, LOOPS, require, take


DIS = roots.cs.Cs(roots.cs.CS_ARCH_X86, roots.cs.CS_MODE_64)
DIS.detail = True
D = 1 << 18


def seed(n):
    if n < 2:
        return n
    if n >= roots.SIGN:
        return n >> 1
    return n//4 + 1 if n < D else n//D + D//4


def proof():
    checks = {}
    solver = fixed_predicates.Solver()

    def check(label, model, counterexample, expected="unsat", logic="QF_BV"):
        query = f"(reset)(set-option :timeout 5000)(set-logic {logic}){model}"
        query += f"(assert {counterexample})(check-sat)"
        answer = solver.run(solver.ctx, query.encode()).decode().strip()
        require(answer == expected, label, answer)
        checks[label] = answer

    try:
        # SHR by one sets OF to bit 63. Both JO and JNO use it before
        # another instruction modifies the flags. LEA preserves ZF in A.
        word = """(declare-const n (_ BitVec 64))
          (define-fun h () (_ BitVec 64) (bvlshr n (_ bv1 64)))
          (define-fun high () Bool (= ((_ extract 63 63) n) #b1))
          (define-fun x () (_ BitVec 64) (bvlshr h (_ bv17 64)))
          (define-fun z () Bool (= x (_ bv0 64)))
          (define-fun a () (_ BitVec 32)
            (bvlshr (bvadd ((_ extract 31 0) n) (_ bv4 32)) (_ bv2 32)))
          (define-fun bc () (_ BitVec 32)
            (bvadd (bvlshr ((_ extract 31 0) h) (_ bv1 32)) (_ bv1 32)))
          (define-fun large () (_ BitVec 64) (bvadd x (_ bv65536 64)))"""
        check("threshold and small arithmetic", word, """
          (or (distinct z (bvult n (_ bv262144 64)))
              (distinct x (bvlshr n (_ bv18 64)))
              (and z (or (distinct a bc)
                 (distinct ((_ zero_extend 32) a) (bvadd (bvlshr n (_ bv2 64)) (_ bv1 64)))))
              (bvult large x))""")
        # A first IDIV by a positive divisor cannot fault, even for
        # INT64_MIN. The delayed write of R10D therefore precedes any
        # possible #DE, including quotient overflow, and every exit.
        check("positive first divisor", word, """
          (and (bvuge n (_ bv2 64))
            (bvsle (ite high h (ite z ((_ zero_extend 32) bc) large)) (_ bv0 64)))""")
        # Reuse n here for the 64-bit sum produced by ADD. MOV preserves
        # SF, then JNS skips INC for all nonnegative sums.
        check("signed increment", word, """
          (distinct (ite high (bvadd n (_ bv1 64)) n) (bvadd n (bvlshr n (_ bv63 64))))""")

        # For D=4 and D=2^18 the same tangent works: (r-D/2)^2>=0,
        # so floor(n/D)+D/4 >= r. Check both domains as unbounded
        # integers including the upper and convergence bounds.
        for d, lo, hi in [(4, 2, D-1), (D, D, roots.SIGN-1)]:
            model = f"""
              (declare-const n Int) (declare-const r Int) (declare-const q Int)
              (assert (and (<= {lo} n {hi}) (<= 1 r {roots.ROOT_LIMIT})
                (<= (* r r) n) (< n (* (+ r 1) (+ r 1)))
                (<= (* {d} q) n) (< n (* {d} (+ q 1)))))
              (define-fun y () Int (+ q {d//4}))"""
            for key, bad in [("lower", "(< y r)"), ("upper", "(> (* 2 y) n)"),
                             ("ratio", "(> y (* 16384 r))")]:
                check(f"D={d} {key}", model, bad, logic="QF_NIA")
            check(f"D={d} one too small", model,
                  f"(and (= n {(d//2)**2}) (< (- y 1) r))", "sat", "QF_NIA")
    finally:
        solver.close()
    # Nonterminal errors halve, so after at most 14 divisions the
    # estimate is at most 2r. The shared squared-error bound then takes
    # one step to its first denominator and at most six further steps.
    shared = roots.induction()
    return dict(linear=checks, shared=shared,
                maximum_positive_divisions=14+1+roots.bounds()["positive_shifted"])


def original(raw, site):
    n, guard, small, wide, loop, end = LOOPS[site]
    reg = "ebx" if site == "root_a" else "r10d"
    init = f"mov {reg}, 0xb504f333"
    table = ["lea r11, [rip + 0x1eca9a4]"] if site == "root_c" else []
    short_table = ["lea r11, [rip + 0x1eca954]"] if site == "root_c" else []
    take(DIS, raw, guard, f"cmp {n}, 2", f"jb {small:#x}", f"mov rdx, {n}", "shr rdx, 1",
         init, *table, f"jmp {loop:#x}")
    require(take(DIS, raw, small, f"mov rsi, {n}", init, *short_table) == end, "short path")
    take(DIS, raw, end, "test rsi, rsi")
    joint = take(DIS, raw, wide, f"mov rax, {n}", "cqo", "idiv rsi")
    require(take(DIS, raw, joint, "add rax, rsi", "mov rdx, rax", "shr rdx, 0x3f",
                 "add rdx, rax", "sar rdx, 1", "cmp rdx, rsi", f"jge {end:#x}") == loop,
            "original loop")
    take(DIS, raw, loop, "mov rsi, rdx", f"mov rax, {n}", "or rax, rdx", "shr rax, 0x20",
         f"jne {wide:#x}", f"mov eax, e{n[1:]}", "xor edx, edx", "div esi", f"jmp {joint:#x}")


def linked(image, site):
    n, guard, small, wide, _, end = LOOPS[site]
    _, start, stop, hit, miss = inplace.ROOTS[site]
    require(start == guard and hit == miss == end, "root boundaries", site)
    init = [] if site == "root_a" else ["mov r10d, 0xb504f333"]
    p = take(DIS, image, wide, f"mov rax, {n}", "cqo")
    require(p == wide+5, "fault PC", site)
    p = take(DIS, image, p, "idiv rsi", *init, "add rax, rsi", "mov rdx, rax")
    tail = take(DIS, image, p, f"jns {p+5:#x}", "inc rdx", "sar rdx, 1", "cmp rdx, rsi",
                f"jge {end:#x}", "mov rsi, rdx", f"or rdx, {n}", "shr rdx, 0x20", f"jmp {wide:#x}")
    if site == "root_a":
        pc = take(DIS, image, start, "mov ebx, 0xb504f333", "mov rsi, rdi", "cmp rdi, 2",
                  f"jb {end:#x}", "shr rsi, 1", f"jno {tail:#x}")
        rest = take(DIS, image, tail, "shr rsi, 0x11", "lea rsi, [rsi + 0x10000]",
                    f"jne {wide:#x}", "lea esi, [rdi + 4]", "shr esi, 2", f"jmp {wide:#x}")
    else:
        table = ["lea r11, [rip + 0x1eca9b0]"] if site == "root_c" else []
        pc = take(DIS, image, start, "cmp rcx, 2", f"jb {small:#x}", *table,
                  "mov rsi, rcx", "shr rsi, 1", f"jo {wide:#x}", "mov rax, rsi",
                  "shr rax, 0x11", f"je {tail:#x}", "lea rsi, [rax + 0x10000]")
        rest = take(DIS, image, tail, "shr esi, 1", "inc esi", f"jmp {wide:#x}", "nop")
    require(pc == wide and rest == stop, "partial block", site)


def frame(image):
    elf = ELFFile(BytesIO(image))
    roots.rx(elf, START, END)
    base, frames = unwind._info(elf)
    fde = frames._parse_entry_at(dict(unwind.index(elf))[START]-base)
    require(fde["initial_location"] == START and START+fde["address_range"] == END, "frame")
    code = {i.address: i for i in DIS.disasm(image[START:END], START)}
    require(max(code)+code[max(code)].size == END, "truncated function")
    states = {}
    for name, (_, a, b, _, _) in inplace.ROOTS.items():
        state = states[name] = unwind._state(fde, a)
        require(all(unwind._state(fde, i) == state for i in range(a, b)), "frame changes", name)
        for pc, i in code.items():
            if not i.group(CS_GRP_JUMP) and not i.group(CS_GRP_CALL):
                continue
            dest = i.operands[0]
            if dest.type != X86_OP_IMM:
                require(i.group(CS_GRP_CALL), "indirect branch", hex(pc))
            elif a <= dest.imm < b:
                require(dest.imm in code and (dest.imm == a or a <= pc < b), "other edge", hex(pc))
    return len(code), states


def shape(raw, candidate):
    require(sha256(raw).hexdigest() == ORIGINAL, "wrong Linux build")
    expected = bytearray(raw[START:END])
    for site, (_, a, b, _, _) in inplace.ROOTS.items():
        original(raw, site)
        linked(candidate, site)
        expected[a-START:b-START] = candidate[a:b]
    require(expected == candidate[START:END], "other coordinate change")
    before, old = frame(raw)
    after, new = frame(candidate)
    require(old == new, "unwind mismatch")
    return [before, after]


def negative(raw, candidate):
    """Change one instruction only inside a guest. Each witness must fail."""
    observed = {}
    for site, (_, a, b, _, _) in inplace.ROOTS.items():
        reg, _, _, wide, *_ = LOOPS[site]
        code = list(DIS.disasm(candidate[a:b], a))
        lea, = [i for i in code if i.mnemonic == "lea" and "0x10000" in i.op_str]
        jns, = [i for i in code if i.mnemonic == "jns"]
        flag, = [i for i in code if i.mnemonic == "or"]
        witnesses = [("lower", (D//2)**2, lea.address+lea.disp_offset, (65535).to_bytes(4, "little")),
                     ("round", roots.MASK-1, jns.address, b"\xeb"),
                     ("flags", roots.MASK-1, flag.address, bytes.fromhex("48 31 d2"))]
        reference = roots.Run(raw, site)
        for key, n, addr, mutation in witnesses:
            state = blocks.registers(Random(27144646)) | {reg: n}
            runner = roots.Run(candidate, site, iteration_pc=wide+5)
            runner.vm.mem_write(blocks.B+addr, mutation)
            old, new = reference.run(state), runner.run(state)
            changed = [k for k in old if old[k] != new[k]]
            require(changed and (key != "flags" or (changed == ["eflags"] and
                    runner.faults == reference.faults == [0])), "missed mutation", key, site)
            observed[site+"/"+key] = changed
    return observed


def verify(raw, candidate):
    instructions = shape(raw, candidate)
    pcs = {s: row[3]+5 for s, row in LOOPS.items()}
    return dict(instructions=instructions, proof=proof(),
                counts=roots.vectors(raw, candidate, iteration_pcs=pcs),
                negative=negative(raw, candidate))
