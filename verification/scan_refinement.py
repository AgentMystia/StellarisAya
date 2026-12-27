"""One-read refinement of linked scalar searches on Linux 4.6.2.

Decode both products independently of the assembly templates and search.py.
Between two reads the CPU may execute only a finite, register-only path.
Compare its next read or normal exit with one step of the scalar specification.
At a fault only the read prefix, address and size are observed. An interrupt
handler inspecting the temporary registers or the PC can distinguish images.
"""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
import io
import json
from pathlib import Path
import random
import re
import struct

import unicorn as uc
from capstone import CS_ARCH_X86, CS_GRP_JUMP, CS_GRP_RET, CS_MODE_64, Cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

from patcher import ORIGINAL, build, unwind
from . import blocks, scan_interference, serial_vectors
from .contracts import register
from .fixed_predicates import Solver


DIS = Cs(CS_ARCH_X86, CS_MODE_64)
DIS.detail = True


def require(ok, *detail):
    if not ok:
        raise ValueError(*detail)


def instructions(data, start, end):
    code = list(DIS.disasm(data[start:end], start))
    require(code and code[-1].address + code[-1].size == end, "partial decode", hex(start))
    return code


def immediate(ins):
    arg, = ins.operands
    require(arg.type == X86_OP_IMM, "indirect transfer", hex(ins.address))
    return arg.imm


def gp(ins, arg):
    require(arg.type == X86_OP_REG and arg.size == 8, "64-bit register", hex(ins.address))
    return ins.reg_name(arg.reg)


def needle(ins, arg):
    if arg.type == X86_OP_REG:
        return ins.reg_name(arg.reg)
    require(arg.type == X86_OP_IMM, "key", hex(ins.address))
    return arg.imm


@dataclass(frozen=True)
class Inputs:
    base: str
    cursor: str
    limit: str
    key: str | int
    width: int
    scale: int

    @property
    def step(self):
        return self.width // self.scale


def inputs(code):
    first, _, _, bound = code[:4]
    src, key = first.operands
    base = first.reg_name(src.mem.base)
    cursor = first.reg_name(src.mem.index)
    limit = gp(bound, bound.operands[0])
    key = needle(first, key)
    require(first.mnemonic == bound.mnemonic == "cmp" and src.type == X86_OP_MEM and
            (src.size, src.mem.scale) in {(2, 2), (4, 1), (4, 4)} and base and cursor and
            len({base, cursor, limit, "rsp"}) == 4 and register(key) not in (cursor, limit),
            "stock search operands", hex(first.address))
    return Inputs(base, cursor, limit, key, src.size, src.mem.scale)


def decode(code, spec, hit, miss):
    """Rename registers only after checking each decoded operand and width."""
    labels = {ins.address: j for j, ins in enumerate(code)}
    require(hit != miss and hit not in labels and miss not in labels, "interior exit")
    labels.update({hit: "hit", miss: "miss"})
    regs = {spec.cursor: "p", spec.limit: "l"}
    result = []
    for ins in code:
        op, args, pc = ins.mnemonic, ins.operands, hex(ins.address)
        if op == "nop":
            result.append((op,))
        elif op == "test":
            require(len(args) == 2 and gp(ins, args[0]) == gp(ins, args[1]) == spec.cursor,
                    "cursor guard", pc)
            result.append(("test",))
        elif op in ("jb", "jbe", "je", "jne", "jmp"):
            dest = immediate(ins)
            require(dest in labels, "edge outside search", pc, hex(dest))
            result.append((op, labels[dest]))
        elif op == "cmp" and args[0].type == X86_OP_MEM:
            src, key = args
            mem = src.mem
            require(ins.addr_size == 8 and not mem.segment and src.size == spec.width and
                    ins.reg_name(mem.base) == spec.base and ins.reg_name(mem.index) == spec.cursor and
                    mem.scale == spec.scale and needle(ins, key) == spec.key, "read or key", pc)
            result.append(("read", mem.disp))
        else:
            require(op in ("cmp", "add", "sub", "lea"), "unexpected instruction", pc, op)
            dst, src = args
            reg = gp(ins, dst)
            require(reg in regs, "other register", pc)
            if op == "lea":
                m = src.mem
                require(src.type == X86_OP_MEM and not m.index and not m.segment and
                        ins.addr_size == 8 and ins.reg_name(m.base) == reg, "LEA", pc)
                value = m.disp
            elif op == "cmp" and src.type == X86_OP_REG:
                rhs = gp(ins, src)
                require(rhs in regs, "other operand", pc)
                value = regs[rhs]
            else:
                require(src.type == X86_OP_IMM, "immediate", pc)
                value = src.imm
            result.append((op, regs[reg], value))
    if code[-1].mnemonic != "jmp":
        fall = code[-1].address + code[-1].size
        require(fall in (hit, miss), "fallthrough outside search", hex(fall))
        result.append(("jmp", labels[fall]))
    return tuple(result)


def bv(value):
    return f"(_ bv{value % (1 << 64)} 64)"


def walk(program, ip, p, limit, *, consume):
    """Explore all internal paths until the next read or exit.

    A CMP of equal operands sets exactly PF and ZF among the six status
    flags, at every operand width in use. Prove that equality holds at
    both normal exits. Neither LEA nor the allowed transfers change flags.
    """
    stack = [(ip, {"p": p, "l": limit}, None, "true", frozenset())]
    while stack:
        pc, regs, flags, guard, visited = stack.pop()
        if pc in ("hit", "miss"):
            require(flags is not None and flags[2], "exit without CMP")
            yield pc, regs, flags[0], guard
            continue
        require(0 <= pc < len(program), "fallthrough", pc)
        op, *args = program[pc]
        if op == "read" and (visited or not consume):
            yield pc, regs, None, guard
            continue
        require(pc not in visited, "internal cycle", pc)
        visited = visited | {pc}
        if op == "read":
            flags = ("match", None, True)
        elif op == "test":
            flags = (f"(= {regs['p']} {bv(0)})", "false", False)
        elif op == "cmp":
            a, b = args
            x = regs[a]
            y = regs[b] if isinstance(b, str) else bv(b)
            flags = (f"(= {x} {y})", f"(bvult {x} {y})", True)
        elif op in ("lea", "add", "sub"):
            reg, delta = args
            d = bv(-delta if op == "sub" else delta)
            regs = regs | {reg: f"(bvadd {regs[reg]} {d})"}
            if op != "lea":
                flags = None
        elif op == "jmp":
            stack.append((args[0], regs, flags, guard, visited))
            continue
        elif op != "nop":
            require(flags is not None, "branch without CMP", pc)
            eq, below, _ = flags
            require(below is not None or op in ("je", "jne"), "key order branch")
            take = {"je": eq, "jne": f"(not {eq})", "jb": below,
                    "jbe": f"(or {eq} {below})"}[op]
            stack.append((args[0], regs, flags, f"(and {guard} {take})", visited))
            guard = f"(and {guard} (not {take}))"
        stack.append((pc + 1, regs, flags, guard, visited))


DOMAIN = """
(reset) (set-logic QF_BV)
(define-sort U () (_ BitVec 64))
(declare-const q U) (declare-const end U)
(declare-const base U) (declare-const match Bool)
"""


def prove(program, spec, *, arbitrary):
    """Check a complete one-step simulation, even for arbitrary 64-bit limits.

    q/end are the scalar registers. A group read j has p=q-j*step and
    l=end-block. A tail read has p=q, l=end. No bound on the tail is
    needed, even if the incoming limit is zero or is not stride aligned.
    """
    reads = [pc for pc, instr in enumerate(program) if instr[0] == "read"]
    lanes = len(reads) - 1
    require(lanes in (0, 4, 8, 16), "unmodeled group size", lanes)
    block = bv(lanes * spec.step)
    nxt = f"(bvadd q {bv(spec.step)})"
    scale = bv(spec.scale)

    def relation(pc, scalar, p, limit):
        lane = reads.index(pc)
        if lane == lanes:
            return f"(and (= {p} {scalar}) (= {limit} end))"
        return f"""(and (bvuge end {block}) (= {limit} (bvsub end {block}))
                    (bvule {p} {limit}) (= {scalar} (bvadd {p} {bv(lane * spec.step)})))"""

    def obligation(pc):
        start = pc is None
        if start:
            premise, p, limit = "true", "q" if arbitrary else bv(0), "end"
        else:
            lane = reads.index(pc)
            p = "q" if lane == lanes else f"(bvsub q {bv(lane * spec.step)})"
            limit = "end" if lane == lanes else f"(bvsub end {block})"
            premise = relation(pc, "q", p, limit)
        clauses = []
        if not start:
            disp = bv(program[pc][1])
            clauses.append(f"""(= (bvadd base (bvmul q {scale}))
                                  (bvadd base (bvadd (bvmul {p} {scale}) {disp})))""")
        for dest, out, equal, guard in walk(program, 0 if start else pc, p, limit,
                                            consume=not start):
            a, b = out["p"], out["l"]
            if dest in ("hit", "miss"):
                require(not start, "exit before first read")
                status = "match" if dest == "hit" else f"(and (not match) (= {nxt} end))"
                pos = "q" if dest == "hit" else "end"
                post = f"(and {status} {equal} (= {a} {pos}) (= {b} end))"
            else:
                post = relation(dest, p if start else nxt, a, b)
                if not start:
                    post = f"(and (not match) (distinct {nxt} end) {post})"
            clauses.append(f"(=> {guard} {post})")
        require(clauses, "no transition")
        return f"(=> {premise} (and {' '.join(clauses)}))"

    claims = [obligation(pc) for pc in [None, *reads]]
    solver = Solver()
    try:
        for index, claim in enumerate(claims):
            query = f"{DOMAIN} (assert (not {claim})) (check-sat)"
            answer = solver.run(solver.ctx, query.encode()).decode().strip()
            require(answer == "unsat", "invalid step", index, answer)
    finally:
        solver.close()
    return len(claims)


def previous(ins, taken, fact):
    """A sufficient fact on one edge of the caller, before ins."""
    reg, need = fact
    op, args = ins.mnemonic, ins.operands
    if need == "positive" and ((op == "jg" and taken) or (op == "jle" and not taken)):
        return reg, "tested"
    if args and args[0].type == X86_OP_REG and register(ins.reg_name(args[0].reg)) == reg:
        size = args[0].size
        same = len(args) == 2 and args[1].type == X86_OP_REG and args[0].reg == args[1].reg
        if need == "zero" and op == "xor" and same and size in (4, 8):
            return None
        if need == "tested" and op == "test" and same and size == 4:
            return reg, "u32"
        if need == "u32" and op == "mov" and size == 4:
            return None
        if need == "scaled" and size == 8:
            if op == "shl" and args[1].type == X86_OP_IMM and args[1].imm == 2:
                return reg, "positive"
            if op == "lea" and args[1].type == X86_OP_MEM:
                m = args[1].mem
                if not m.base and m.index and not m.disp and m.scale == 4 and ins.addr_size == 8:
                    return ins.reg_name(m.index), "positive"
    writes = {register(ins.reg_name(r)) for r in ins.regs_access()[1]}
    require(reg not in writes and op != "call" and
            (need != "tested" or not ({"eflags", "rflags"} & writes)),
            "unproved caller fact", hex(ins.address), fact, ins.mnemonic, ins.op_str)
    return fact


def predecessors(code, loops):
    """Summarize only complete scans. Their stale tails have no fallthrough."""
    pred = defaultdict(list)
    for ins in code:
        pc = ins.address
        if pc in loops:
            _, _, hit, miss = loops[pc]
            for dest in (hit, miss):
                pred[dest].append((pc, None))
        elif any(a < pc < row[1] for a, row in loops.items()):
            continue
        else:
            if ins.group(CS_GRP_JUMP):
                pred[immediate(ins)].append((pc, True))
            if ins.mnemonic not in ("jmp", "ud2") and not ins.group(CS_GRP_RET):
                pred[pc + ins.size].append((pc, False))
    return pred


def entry(code, loops, start):
    """Prove the two loop preconditions on every incoming normal path.

    Follow both sides of outer joins. At a repeated (PC, demand) the same
    invariant is required on all predecessors, including non-back edges.
    An unresolved demand at function entry is an error.
    """
    spec = loops[start][0]
    work = [(start, (spec.cursor, "zero")),
            (start, (spec.limit, "scaled" if spec.step == 4 else "positive"))]
    pred = predecessors(code, loops)
    by_pc = {ins.address: ins for ins in code}
    seen, evidence = set(), defaultdict(set)
    while work:
        dest, fact = work.pop()
        if (dest, fact) in seen:
            continue
        seen.add((dest, fact))
        require(dest != code[0].address, "unproved at caller entry", hex(start), fact)
        require(pred[dest] or by_pc[dest].mnemonic == "nop",
                "caller path has no predecessor", hex(dest))
        for pc, taken in pred[dest]:
            if taken is None:
                require(fact[0] != loops[pc][0].cursor and fact[1] != "tested",
                        "unproved across scan", hex(pc), fact)
                before = fact
            else:
                before = previous(by_pc[pc], taken, fact)
            if before != fact:
                evidence[fact[1]].add(hex(pc))
            if before is not None:
                work.append((pc, before))
    expected = {"zero", "positive", "tested", "u32"}
    if spec.step == 4:
        expected.add("scaled")
    require(evidence.keys() == expected, "missing caller facts", hex(start))
    used = {pc for pc, _ in seen} | {int(pc, 16) for pcs in evidence.values() for pc in pcs}
    return used, {k: sorted(v) for k, v in sorted(evidence.items())}


def extensions(elf):
    sec = elf.get_section_by_name(".eh_frame.sre")
    if not sec:
        return {}
    info = CallFrameInfo(io.BytesIO(sec.data()), sec.data_size, sec["sh_addr"],
                         elf.get_dwarf_info().structs, for_eh_frame=True)
    return {pc: info._parse_entry_at(addr - sec["sh_addr"]) for pc, addr in unwind.index(elf)
            if sec["sh_addr"] <= addr < sec["sh_addr"] + sec.data_size}


def covered(elf, lo, hi):
    return any(s["p_type"] == "PT_LOAD" and s["p_flags"] == 5 and
               s["p_vaddr"] == s["p_offset"] <= lo < hi <= s["p_vaddr"] + s["p_filesz"]
               for s in elf.iter_segments())


def direct(data, elf, code, protected, allowed):
    """Check even apparent rel32 branches in executable bytes plus nearby rel8.

    Discard embedded bytes only inside a decoded instruction. Each accepted
    transfer has already participated in the proof of the corresponding path.
    """
    interior = {k: pc for pc, ins in code.items() for k in range(pc + 1, pc + ins.size)}
    require(not (interior.keys() & code.keys()), "overlapping instructions")
    targets = {k for pc in protected for k in range(pc, pc + code[pc].size)}
    visited = set()
    ignored = 0

    def edge(pc, dest):
        nonlocal ignored
        if dest not in targets:
            return
        if pc in interior:
            owner = code[interior[pc]]
            if owner.group(CS_GRP_JUMP) and immediate(owner) == dest:
                pc = owner.address
            else:
                ignored += 1
                return
        ins = code.get(pc)
        require(pc in allowed and ins is not None and ins.group(CS_GRP_JUMP) and
                immediate(ins) == dest and dest in code, "unproved direct edge", hex(pc), hex(dest))
        visited.add(pc)

    for segment in elf.iter_segments():
        if segment["p_type"] != "PT_LOAD" or not segment["p_flags"] & 1:
            continue
        lo = segment["p_vaddr"]
        hi = lo + segment["p_filesz"]
        require(lo == segment["p_offset"], "RX mapping")
        for match in re.finditer(rb"[\xe8\xe9\x0f]", data[lo:hi]):
            pc = lo + match.start()
            if data[pc] == 0x0f and (pc + 1 == hi or not 0x80 <= data[pc + 1] <= 0x8f):
                continue
            end = pc + (6 if data[pc] == 0x0f else 5)
            if end <= hi:
                edge(pc, end + struct.unpack_from("<i", data, end - 4)[0])
    cursor = 0
    for dest in sorted(targets):
        for pc in range(max(cursor, dest - 129), dest + 127):
            op = data[pc]
            if op == 0xeb or 0x70 <= op <= 0x7f or 0xe0 <= op <= 0xe3:
                edge(pc, pc + 2 + struct.unpack_from("b", data, pc + 1)[0])
        cursor = dest + 127
    for sec in elf.iter_sections():
        if sec["sh_type"] == "SHT_RELA":
            for _, _, value in struct.iter_unpack("<QQq", sec.data()):
                require(value not in targets, "relocation into guarded path", hex(value))
    return dict(edges=len(visited), embedded=ignored, guarded_bytes=len(targets))


def negatives(seq, spec, hit, miss, rejected):
    """Modify one linked instruction at a time, without writing any file."""
    reads = [i for i, ins in enumerate(seq)
             if ins.mnemonic == "cmp" and ins.operands[0].type == X86_OP_MEM]
    branch = seq[reads[0] + 1]
    lane = seq[reads[1]]
    require(branch.mnemonic == "je" and lane.disp_size == 1, "mutation sites")
    changes = {
        "short_circuit": (reads[0] + 1, branch.imm_offset, bytes(branch.imm_size), "invalid step"),
        "address": (reads[1], lane.disp_offset, b"\x01", "invalid step"),
        "flags": (-2, 0, serial_vectors.clobber_flags(seq[-2]), "exit without CMP"),
    }
    if seq[0].mnemonic == "test":
        changes["upper_half"] = (0, 0, bytes([seq[0].bytes[0] & ~8]), "64-bit register")
    for kind, (index, at, change, expected) in changes.items():
        ins = seq[index]
        raw = bytearray(ins.bytes)
        raw[at:at + len(change)] = change
        damaged, = DIS.disasm(bytes(raw), ins.address)
        require(damaged.size == ins.size, "mutation width")
        modified = seq.copy()
        modified[index] = damaged
        try:
            program = decode(modified, spec, hit, miss)
            key = spec.width, spec.scale, program, expected
            if key in rejected:
                continue
            prove(program, spec, arbitrary=seq[0].mnemonic == "test")
        except ValueError as exc:
            require(exc.args[0] == expected, "unexpected rejection", kind, exc)
            if expected == "invalid step":
                require(exc.args[-1] == "sat", "expected a concrete witness", exc)
                rejected.add(key)
        else:
            raise ValueError("mutation accepted", kind, hex(ins.address))
    return {kind: hex(seq[row[0]].address) for kind, row in changes.items()}


def publish(guests, name, spec, state, key, other):
    """Move a match from index 2 to index 1, between two instructions."""
    site = build.PRECISE_SCANS[name]
    w = spec.width
    for offset, n, move in ((0, 9, True), (16, 8, True), (16, 9, False), (16, 9, True)):
        base = blocks.END - 4096 + offset - w
        state.update({spec.base: base, spec.cursor: 0, spec.limit: n * spec.step})
        values = other * 2 + key + other * (n - 3)
        write = key + other if move else other + key
        for pos, index in enumerate((1, n, 2) if move else (2, 2, 2)):
            expected = [(uc.UC_MEM_READ, base + i * w, w) for i in range(min(n, index + 1))]
            answers = []
            for g in guests:
                pc, regs, after = scan_interference.observe(
                    g, site, state, base, values, pos * w, write, destination=w)
                require(pc == (site[4] if index == n else site[3]) and
                        regs[spec.cursor] == spec.step * index and g.trace == expected and
                        after == other + write + values[3*w:], name, "publication", pos)
                answers.append([g.uc.reg_read(r) for r in blocks.REG.values()])
            require(answers[0] == answers[1], name, "registers after publication", pos)


def boundary_runs(stock, candidate, specs, sites):
    """Resume a retained ADD and test offsets ordinary gameplay need not use.

    The final accessible key always abuts an unmapped page. In a v20 body
    the retained ADD can send the final cursor back to the unguarded group
    and read off the end. Do not assume a game path reaches this ADD.
    """
    rng = random.Random(27144646)
    guests = [serial_vectors.guest(data, build.PRECISE_SCANS) for data in (stock, candidate)]
    mask = (1 << 64) - 1
    runs, context = {}, {}
    normal = faults = 0
    for name, (_, pc, _, hit, miss) in build.PRECISE_SCANS.items():
        spec = specs[name]
        step, width = spec.step, spec.width
        group = (sites[name]["lanes"] or 4) * step
        old = list(DIS.disasm(stock[pc:pc + 40], pc, count=3))
        resume = old[2].address
        require(old[2].mnemonic == "add", name, "stock suffix")
        state = blocks.registers(rng)
        state["eflags"] |= rng.getrandbits(12) & 0x8d5
        key = spec.key if isinstance(spec.key, int) else state[register(spec.key)]
        key &= (1 << (8 * width)) - 1
        matching = key.to_bytes(width, "little")
        different = (key ^ 1).to_bytes(width, "little")
        publish(guests, name, spec, state, matching, different)
        def compare(first, cursor, end, count, *, loaded=None):
            data = different * count if loaded is None else loaded
            address = blocks.END - len(data)
            off = cursor + (step if first == resume else 0)
            state.update({spec.cursor: cursor, spec.limit: end,
                          spec.base: (address - off * spec.scale) & mask})
            pair = []
            for g in guests:
                g.enter = blocks.B + first
                pair.append(serial_vectors.run(g, state, address, data))
            return pair

        baseline, trial = compare(resume, group - step * 2, group, 1)
        require(baseline[0] == miss and baseline[1] == [(uc.UC_MEM_READ, blocks.END - width, width)],
                name, "expected final read")
        if sites[name]["arbitrary_cursor"]:
            require(baseline == trial, name, "resumed exit")
            runs[name] = "equal"
        else:
            require(trial == (None, baseline[1] + [(uc.UC_MEM_READ_UNMAPPED, blocks.END, width)], {}),
                    name, "missing unguarded counterexample")
            runs[name] = "extra_read"
        for start, count in ((1, 1), ((1 << 64) - step, 2), (1 << 32, 1)):
            # The high-half-only cursor detects a truncated TEST r32,r32.
            end = (start + count * step) & mask
            baseline, trial = compare(pc, start, end, count)
            require(baseline[0] == miss and len(baseline[1]) == count, name, "boundary miss")
            if sites[name]["arbitrary_cursor"] or end < group:
                require(baseline == trial, name, "boundary", start)
            else:
                require(trial[0] is None, name, "expected high-half counterexample")
        baseline, trial = compare(pc, 0, 0x7fffffff * step, 1, loaded=matching)
        require(baseline == trial and trial[0] == hit, name, "maximum count first hit")
        baseline, trial = compare(pc, 0, group, 0)
        require(baseline == trial == (None, [(uc.UC_MEM_READ_UNMAPPED, blocks.END, width)], {}),
                name, "first fault")
        limits = [g.uc.reg_read(blocks.REG[spec.limit]) for g in guests]
        if limits[0] != limits[1]:
            context[name] = dict(register=spec.limit, stock=limits[0], candidate=limits[1])
        for n, readable, found, pad in serial_vectors.cases():
            addr = blocks.END - readable * width - pad
            state.update({spec.base: addr, spec.limit: n * step, spec.cursor: 0})
            data = bytearray(different * readable)
            if found >= 0:
                data[found*width:(found+1)*width] = data[-width:] = matching
            ref, got = [serial_vectors.run(g, state, addr, bytes(data)) for g in guests]
            count = found + 1 if found >= 0 else readable
            reads = [(uc.UC_MEM_READ, addr + i * width, width) for i in range(count)]
            if found < 0 and readable < n:
                reads.append((uc.UC_MEM_READ_UNMAPPED, blocks.END, width))
                expected = (None, reads, {})
                faults += 1
            else:
                exit_pc = hit if found >= 0 else miss
                regs = state | {spec.cursor: (found if found >= 0 else n) * step,
                                "rip": blocks.B + exit_pc,
                                "eflags": (state["eflags"] & ~0x8d5) | 0x44}
                expected = (exit_pc, reads, regs)
                normal += 1
            require(ref == got == expected, name, "scalar case", n, readable, found, pad)
    return dict(pairs=6 * len(sites), resumed=runs, first_fault_context=context,
                publications=12 * len(sites), normal=normal, faults=faults)


def verify(original_bytes, candidate_bytes, *, require_arbitrary=False):
    """Audit original and linked scalar loops independently of their layout."""
    require(__debug__ and build.digest(original_bytes) == ORIGINAL, "need original 27144646")
    stock, linked = [ELFFile(io.BytesIO(data)) for data in (original_bytes, candidate_bytes)]
    frames = unwind.index(stock)
    addr, info = unwind._info(stock)
    extra = extensions(linked)
    by_frame = defaultdict(dict)
    bodies = {}
    report, proofs, specs = {}, {}, {}
    changes, rejected = {}, set()

    def check(seq, spec, hit, miss):
        program = decode(seq, spec, hit, miss)
        key = spec.width, spec.scale, program
        arbitrary = program[0][0] in ("test", "read")
        if key not in proofs:
            proofs[key] = prove(program, spec, arbitrary=arbitrary)
        return proofs[key] - 2, arbitrary

    for name, (_, pc, cut, hit, miss) in build.PRECISE_SCANS.items():
        lo, slot = frames[bisect_right(frames, (pc, 1 << 64)) - 1]
        frame = info._parse_entry_at(slot - addr)
        hi = lo + frame["address_range"]
        old = list(DIS.disasm(original_bytes[pc:pc + 48], pc, count=5))
        stop = old[-1].address + old[-1].size
        if stop != miss:
            jump = next(DIS.disasm(original_bytes[stop:stop + 15], stop, count=1))
            require(jump.mnemonic == "jmp", "stock miss", hex(stop))
            stop += jump.size
            old.append(jump)
        specs[name] = spec = inputs(old)
        require(check(old, spec, hit, miss) == (0, True), "expected scalar reference")
        by_frame[lo, hi][pc] = (spec, stop, hit, miss)
        require(candidate_bytes[cut:stop] == original_bytes[cut:stop], "stale bytes", name)
        body, lanes, arbitrary = pc, 0, True
        if original_bytes[pc:cut] != candidate_bytes[pc:cut]:
            redirect = instructions(candidate_bytes, pc, cut)
            require(redirect[0].mnemonic == "jmp" and all(i.mnemonic == "nop" for i in redirect[1:]),
                    "redirect", name)
            body = immediate(redirect[0])
            require(body in extra and body not in bodies, "missing or shared frame", name)
            fde = extra[body]
            end = body + fde["address_range"]
            require(fde["initial_location"] == body and covered(linked, body, end), "body mapping")
            seq = instructions(candidate_bytes, body, end)
            lanes, arbitrary = check(seq, spec, hit, miss)
            require(not require_arbitrary or arbitrary, "requires unrestricted cursor", name)
            if lanes:
                changes[name] = negatives(seq, spec, hit, miss, rejected)
            rule = unwind._state(frame, pc)
            require(all(unwind._state(fde, i.address) == rule for i in seq), "unwind rule", name)
            bodies[body] = seq
        report[name] = dict(entry=hex(pc), body=hex(body), lanes=lanes, arbitrary_cursor=arbitrary,
                            width=spec.width, step=spec.step)
    require(len(report) == 36, "scope changed")
    edges = {}
    for tag, data, elf in (("stock", original_bytes, stock), ("candidate", candidate_bytes, linked)):
        code, protected, allowed = {}, set(), set()
        if tag == "candidate":
            for base, frame in extra.items():
                seq = instructions(data, base, base + frame["address_range"])
                require(seq[-1].mnemonic in ("jmp", "ret", "ud2"), "fallthrough", hex(base))
                for i in seq:
                    code[i.address] = i
                    if base in bodies:
                        protected.add(i.address)
                        allowed.add(i.address)
        for (lo, hi), loops in by_frame.items():
            require(covered(elf, lo, hi), "caller mapping")
            seq = instructions(data, lo, hi)
            code.update({i.address: i for i in seq})
            for pc, (_, stop, _, _) in loops.items():
                used, facts = entry(seq, loops, pc)
                for at in used - loops.keys():
                    require(code[at].bytes == original_bytes[at:at + code[at].size],
                            "changed caller path", hex(at))
                protected.update(used)
                key = next(n for n, site in build.PRECISE_SCANS.items() if site[1] == pc)
                require(report[key].setdefault("upstream", facts) == facts, "caller changed", key)
                for i in seq:
                    if pc <= i.address < stop:
                        protected.add(i.address)
                        allowed.add(i.address)
                    elif i.group(CS_GRP_JUMP) and immediate(i) in used:
                        allowed.add(i.address)
        edges[tag] = direct(data, elf, code, protected, allowed)
    arbitrary = [k for k, v in report.items() if v["arbitrary_cursor"]]
    return dict(original=ORIGINAL, candidate=build.digest(candidate_bytes), sites=report,
                boundaries=boundary_runs(original_bytes, candidate_bytes, specs, report),
                arbitrary_cursor=sorted(arbitrary), mutations=changes, sat=len(rejected),
                programs=len(proofs), unsat=sum(proofs.values()), direct=edges, scope=__doc__.strip())


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--require-arbitrary", action="store_true")
    args = parser.parse_args()
    print(json.dumps(verify(args.stock.read_bytes(), args.candidate.read_bytes(),
                            require_arbitrary=args.require_arbitrary), indent=2))
