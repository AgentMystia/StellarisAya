"""Two ordered 32-bit probes per loop at the original economy resource site.

The probes preserve each memory request and may receive fresh values or
faults on each read. Compare all GP registers and arithmetic flags at the
stock normal exits. The PC and processor state of an asynchronous interrupt
or a fault handler are outside this relation.
"""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from random import Random
import json
from unittest.mock import patch

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, build, inplace, unwind
from . import blocks, scan_refinement as scans, serial_vectors
from .fixed_predicates import Solver
from .root_flow import require, take

DIS = scans.DIS
START, STOP = 0xDE1A70, 0xDE1F98
COUNT, LO, PARITY, ENTRY = 0xDE1ABE, 0xDE1AC3, 0xDE1AD4, 0xDE1AE0
CHOOSE, FIRST, SECOND, EMPTY = 0xDE1AE2, 0xDE1AE4, 0xDE1AED, 0xDE1AFD
HIT, MISS = 0xDE1B03, 0xDE1B3C
ZERO, REJECT, CONDITION = 0x3AF75E0, 0xDE1DF5, 0xDE1B4C
SITES = {"inplace_scan": ("inplace_scan", LO, HIT, HIT, MISS)}
GROUP = "inplace_scan.S", SITES


def proof():
    """Discharge the phase invariant for all bit patterns, not just lengths."""
    domain = """
    (reset) (set-logic QF_BV)
    (define-sort U () (_ BitVec 64))
    (declare-const q U) (declare-const e U) (declare-const b U)
    (define-fun step () U (_ bv4 64))
    (define-fun d ((p U)) U (bvsub e p))
    (define-fun second ((p U)) Bool (= (bvand (d p) step) step))
    (define-fun restored () U (bvadd (d q) q))
    (define-fun next () U (bvadd q step))
    (define-fun endcmp () Bool (= next restored))
    """
    claims = {
        "restore": "(distinct e restored)",
        "test_cl": "(xor (second q) (= (bvand ((_ extract 7 0) (d q)) #x04) #x04))",
        "first_cannot_exhaust": "(and (not (second q)) (= next e))",
        "phase_flips": "(= (second q) (second next))",
        "second_request": "(distinct (bvadd b next) (bvadd (bvadd b q) step))",
        "second_end": "(xor endcmp (= next e))",
        "negative_bit3": "(and (= next e) (= (bvand (d q) (_ bv8 64)) (_ bv0 64)))",
        "negative_limit32": "(distinct e ((_ zero_extend 32) ((_ extract 31 0) restored)))",
        "negative_ignore_cursor": "(and (= next e) (= (bvand e step) (_ bv0 64)))",
    }
    answers = {}
    solver = Solver()
    try:
        for name, term in claims.items():
            query = f"{domain} (assert {term}) (check-sat)"
            answers[name] = solver.run(solver.ctx, query.encode()).decode().strip()
            require(answers[name] == ("sat" if name.startswith("negative") else "unsat"), name)
    finally:
        solver.close()
    return answers


def decode(raw, candidate):
    unchanged = ("movsxd r8, ebp", "mov rsi, qword ptr [rdx + 0x10]", "shl rcx, 2",
                 "xor eax, eax", "xor edi, edi")
    read = ("cmp dword ptr [rsi + rdi], ebp", f"je {HIT:#x}", "add rdi, 4")
    for data, empty in ((raw, 0xde1af0), (candidate, EMPTY)):
        require(take(DIS, data, COUNT, "mov ecx, dword ptr [rdx + 0x1c]", "test ecx, ecx",
                     f"jle {empty:#x}", *unchanged) == PARITY, "setup")
        require(take(DIS, data, MISS, f"lea rcx, [rip + {ZERO-MISS-7:#x}]",
                     "cmp rax, qword ptr [rcx]", f"je {REJECT:#x}") == CONDITION, "zero test")
    require(all(i.mnemonic == "nop" for i in scans.instructions(raw, PARITY, ENTRY)), "padding")
    require(take(DIS, raw, ENTRY, *read, "cmp rcx, rdi", f"jne {ENTRY:#x}", f"jmp {MISS:#x}",
                 "xor eax, eax", f"lea rcx, [rip + {ZERO-0xde1af9:#x}]",
                 "cmp rax, qword ptr [rcx]", f"jne {CONDITION:#x}", f"jmp {REJECT:#x}") == HIT,
            "stock scalar and empty arm")
    require(take(DIS, candidate, PARITY, "sub rcx, rdi", "test cl, 4", "lea rcx, [rcx + rdi]",
                 f"jmp {CHOOSE:#x}") == ENTRY, "phase preheader")
    require(take(DIS, candidate, ENTRY, f"jmp {PARITY:#x}", f"jne {SECOND:#x}") == FIRST,
            "original entry")
    require(take(DIS, candidate, FIRST, *read) == SECOND, "first probe")
    require(take(DIS, candidate, SECOND, *read, "cmp rcx, rdi", f"jne {FIRST:#x}",
                 f"jmp {MISS:#x}") == EMPTY, "second probe")
    require(take(DIS, candidate, EMPTY, "xor eax, eax", f"jmp {MISS:#x}", "nop", "nop") == HIT,
            "empty path")


def shape(raw, candidate, *, isolated, global_edges, check_code=decode):
    require(sha256(raw).hexdigest() == ORIGINAL and len(raw) == len(candidate), "wrong images")
    # The integrated verifier can constrain unrelated sites separately.
    if isolated:
        require(raw[:LO] == candidate[:LO] and raw[HIT:] == candidate[HIT:], "nonlocal change")
    require(raw[START:LO] == candidate[START:LO] and raw[HIT:STOP] == candidate[HIT:STOP],
            "other change in economy parent")
    check_code(raw, candidate)
    calls, rules, edges = [], [], {}
    for tag, data in (("stock", raw), ("candidate", candidate)):
        elf = ELFFile(BytesIO(data))
        require(scans.covered(elf, START, STOP), "parent mapping")
        addr, info = unwind._info(elf)
        fde = info._parse_entry_at(dict(unwind.index(elf))[START] - addr)
        require(START + fde["address_range"] == STOP, "frame range")
        rule = unwind._state(fde, LO)
        require(all(unwind._state(fde, pc) == rule for pc in range(LO, HIT)), "stack transition")
        rules.append((rule, fde.lsda_pointer))
        code = {i.address: i for i in scans.instructions(data, START, STOP)}
        calls.append([i.address for i in code.values() if i.group(CS_GRP_CALL)])
        inside = {pc for pc in code if LO <= pc < HIT}
        for pc, ins in code.items():
            if not (ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL)):
                continue
            arg = ins.operands[0]
            if arg.type != X86_OP_IMM:
                require(ins.group(CS_GRP_CALL), "indirect jump in parent", hex(pc))
            elif LO <= arg.imm < HIT:
                require(pc in inside and arg.imm in inside, "other incoming edge", hex(pc))
        if global_edges:
            edges[tag] = scans.direct(data, elf, code, inside, inside)
    require(calls[0] == calls[1] and rules[0] == rules[1], "frame or call changed")
    return dict(calls=list(map(hex, calls[0])), frame=rules[0], edges=edges,
                interval=[hex(LO), hex(HIT)], bytes=HIT-LO, isolated=isolated)


def build_only(stock, out):
    require(sha256(stock).hexdigest() == ORIGINAL, "wrong original")
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    with patch.dict(inplace.GROUPS, {"scan": GROUP}):
        return inplace.make(out, stock, ("scan",))


def machine(data, start=ENTRY, exits=(HIT, MISS), damage=None):
    site = build.PRECISE_SCANS["econ_resource"]
    g = serial_vectors.guest(data, {"econ_resource": site})
    g.enter = blocks.B + start
    g.exits = [blocks.B + e for e in exits]
    g.uc.ctl_set_exits(g.exits)
    if damage is not None:
        pc, patch_bytes = damage
        g.uc.mem_write(blocks.B + pc, patch_bytes)
    return g


def count_paths(stock, candidate):
    """Exercise signed count gating and both responses to the shared load."""
    rng = Random(0xde1abe)
    ptr = blocks.HEAP + 256
    calls = 0
    for empty in (False, True):
        exits = (REJECT, CONDITION) if empty else (HIT, MISS)
        guests = [machine(data, COUNT, exits) for data in (stock, candidate)]
        for g in guests:
            g.uc.mem_map(blocks.B + (ZERO & -4096), 4096, uc.UC_PROT_READ)
        for n in ((0, 0x80000000, 0xffffffff) if empty else (1, 2, 3, 4, 5, 0x7fffffff)):
            for value in (0, 1):
                state = blocks.registers(rng) | dict(rdx=ptr, rbp=0xfffff00d)
                # Use an early hit at INT_MAX, so no large array is needed.
                found = bool(value or n == 0x7fffffff)
                readable = 1 if empty or n == 0x7fffffff else n
                base = blocks.END - readable * 4
                row = blocks.q(base) + bytes(4) + n.to_bytes(4, "little")
                data = bytes((readable-1) * 4) + (0xfffff00d if found else 0).to_bytes(4, "little")
                results = []
                for g in guests:
                    g.uc.mem_write(blocks.B + ZERO, blocks.q(value))
                    g.uc.mem_write(ptr + 0x10, row)
                    results.append(serial_vectors.run(g, state, base, data))
                reads = [(uc.UC_MEM_READ, ptr + 0x1c, 4)]
                if empty:
                    reads.append((uc.UC_MEM_READ, blocks.B + ZERO, 8))
                    stop = CONDITION if value else REJECT
                else:
                    reads.append((uc.UC_MEM_READ, ptr + 0x10, 8))
                    reads += [(uc.UC_MEM_READ, base + 4*i, 4) for i in range(readable)]
                    stop = HIT if found else MISS
                require(results[0] == results[1] and results[0][:2] == (stop, reads),
                        "count dispatch", n, value)
                calls += 1
    return calls


def vectors(raw, candidate):
    """Use independent input bytes and compare each run to the stock ELF."""
    rng = Random(27144646)
    guests = [machine(data) for data in (raw, candidate)]
    key = 0x87654321
    same, other = (k.to_bytes(4, "little") for k in (key, key ^ 1))
    state = blocks.registers(rng) | {"rbp": (1 << 63) | key}
    spec = scans.inputs(list(DIS.disasm(raw[ENTRY:ENTRY+40], ENTRY, count=4)))
    scans.publish(guests, "econ_resource", spec, state, same, other)
    mask = (1 << 64) - 1
    normal = faults = 0

    def case(q, remaining, readable, found, pad=0):
        nonlocal normal, faults
        data = bytearray(other * readable)
        if found >= 0:
            data[4*found:4*found+4] = data[-4:] = same
        address = blocks.END - pad - len(data)
        state = blocks.registers(rng) | dict(rdi=q, rcx=(q+remaining) & mask, rsi=(address-q) & mask)
        state["rbp"] = (state["rbp"] & ~0xffffffff) | key
        state["eflags"] |= rng.getrandbits(12) & 0x8d5
        baseline, trial = [serial_vectors.run(g, state, address, bytes(data)) for g in guests]
        count = found + 1 if found >= 0 else readable
        trace = [(uc.UC_MEM_READ, address + 4*i, 4) for i in range(count)]
        if found < 0 and (not readable or remaining != readable*4):
            trace.append((uc.UC_MEM_READ_UNMAPPED, blocks.END, 4))
            expected = (None, trace, {})
            faults += 1
        else:
            stop = HIT if found >= 0 else MISS
            final = state | dict(rip=blocks.B + stop, eflags=(state["eflags"] & ~0x8d5) | 0x44,
                                 rdi=(q + 4*(found if found >= 0 else readable)) & mask)
            expected = stop, trace, final
            normal += 1
        require(baseline == trial == expected, "scan result", q, remaining, readable, found, pad)

    for n, readable, hit, pad in serial_vectors.cases():
        case(0, n * 4, readable, hit, pad)
    for q in (0, 1, 4, 1 << 32, 1 << 63, mask-7, mask-3, mask):
        for delta in (0, 4, *range(8, 16), (1 << 32)+4, mask-3):
            # For inconsistent limits use hits and read faults, not an
            # arbitrary step cap. Every successful access is still checked.
            count = delta//4 if delta in (4, 8, 12) else 4
            for readable in range(count + 1):
                case(q, delta, readable, -1)
                if readable:
                    case(q, delta, readable, readable-1)
    return dict(normal=normal, faults=faults, writes=12, count_paths=count_paths(raw, candidate))


def controls(stock, candidate):
    """Two wrong continuations and a high-half truncation, only in Unicorn."""
    key = 0x87654321
    base = blocks.END - 4
    state = blocks.registers(Random(27144646)) | dict(rbp=key, rsi=base)
    controls = (
        ("wrong_bit", PARITY+5, b"\x08", 0, 4, key ^ 1),
        ("lost_first", FIRST+4, b"\x00", 0, 8, key),
        ("truncate", PARITY+6, b"\x40", 1 << 32, (1 << 32) + 4, key),
    )
    results = {}
    reference = machine(stock)
    for name, pc, change, q, e, first in controls:
        bad = machine(candidate, damage=(pc, change))
        state.update(rsi=base-q, rdi=q, rcx=e)
        original, modified = [serial_vectors.run(g, state, base, first.to_bytes(4, "little"))
                              for g in (reference, bad)]
        if name == "truncate":
            require(original[:2] == modified[:2] and modified[0] == HIT and
                    [k for k in original[2] if original[2][k] != modified[2][k]] == ["rcx"],
                    "unobserved high half")
        else:
            require(original[0] == (MISS if name == "wrong_bit" else HIT) and
                    modified == (None, original[1] + [(uc.UC_MEM_READ_UNMAPPED, blocks.END, 4)], {}),
                    "unobserved overread", name)
        results[name] = hex(pc)
    return results


def fault_context(stock, candidate):
    """Record a stronger observation that distinguishes the two versions."""
    registers = [r for r in blocks.REG if r not in ("rip", "eflags")]
    guests = [machine(data) for data in (stock, candidate)]
    results = {}
    for count, readable in ((1, 0), (4, 1), (4, 2)):
        base = blocks.END - 4 * readable
        state = blocks.registers(Random(27144646)) | dict(
            rdi=0, rcx=count*4, rsi=base, rbp=1, eflags=0x246)
        pair = [serial_vectors.run(g, state, base, bytes(4 * readable)) for g in guests]
        require(pair[0] == pair[1] and pair[0][0] is None, "expected read fault")
        def values(reg):
            return [g.uc.reg_read(blocks.REG[reg]) for g in guests]
        require(all(a == b for a, b in map(values, registers)), "fault cursor changed")
        flags = [value & 0x8d5 for value in values("eflags")]
        if readable == 1:
            require(flags == [0x14, 0], "CMP versus ADD status", flags)
        results[str(readable)] = dict(count=count, rdi=values("rdi")[0], rcx=values("rcx")[0],
                                      pc=[hex(v-blocks.B) for v in values("rip")],
                                      status=list(map(hex, flags)))
    return results


def verify(raw, candidate, *, isolated=False, global_edges=True):
    """With isolated=False the caller also checks all other allowed regions."""
    require(__debug__, "assertions required")
    return dict(original=sha256(raw).hexdigest(), candidate=sha256(candidate).hexdigest(),
                shape=shape(raw, candidate, isolated=isolated, global_edges=global_edges),
                proof=proof(), vectors=vectors(raw, candidate), controls=controls(raw, candidate),
                fault_context=fault_context(raw, candidate),
                scope=__doc__.strip())


if __name__ == "__main__":
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("stock", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    stock = args.stock.read_bytes()
    data = build_only(stock, args.output)
    audit = verify(stock, data, isolated=True)
    (args.output / "scan.json").write_text(json.dumps(audit, indent=2) + "\n")
    print(audit["shape"]["edges"], audit["vectors"], audit["controls"])
