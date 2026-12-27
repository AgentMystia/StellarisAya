"""An isolated in-place experiment in the four native insertion helpers.

Every caller, CALL, stack write, allocation and payload access remains at
its original address. The verifier accepts the original or a checked
research image as the base for these four edits.
"""
from hashlib import sha256
from io import BytesIO
import argparse
import json
from pathlib import Path
from random import Random
import subprocess

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, unwind
from . import blocks, call_equivalence, fixed_predicates, serial_vectors
from .mutation_refinement_roots import rx
from .root_flow import require, take


SITES = {
    "insert_key": ("exact_insert", 0xa2b2e5, 0xa2b2eb, 0xa2b39a, 0xa2b2eb),
    "insert_copy": ("exact_insert", 0xa2b4a4, 0xa2b4ac, 0xa2b4ac, 0xa2b4ac),
    "insert_link": ("exact_insert", 0xa2b6dd, 0xa2b6e5, 0xa2b6e5, 0xa2b6e5),
    "insert_merge": ("exact_insert", 0xa382e5, 0xa382ed, 0xa382ed, 0xa382ed),
}
FRAMES = {
    "insert_key": (0xa2b210, 0xa2b3a9),
    "insert_copy": (0xa2b3b0, 0xa2b555),
    "insert_link": (0xa2b560, 0xa2b845),
    "insert_merge": (0xa381c0, 0xa383a6),
}
PATCH = {
    "insert_key": bytes.fromhex("0f 84 af 00 00 00"),
    "insert_copy": bytes.fromhex("4a 8d ac 0a f0 ff ff ff"),
    "insert_merge": bytes.fromhex("4a 8d ac 0a f0 ff ff ff"),
    "insert_link": bytes.fromhex("49 8d 9c 04 e0 ff ff ff"),
}
DIS = call_equivalence.dis


def proof():
    """64-bit address arithmetic. No restriction on sizes or aliases."""
    solver = fixed_predicates.Solver()
    declarations = """
      (reset)(set-logic QF_BV)
      (declare-const base (_ BitVec 64)) (declare-const off (_ BitVec 64))
      (declare-const other (_ BitVec 64))
      (define-fun slot () (_ BitVec 64) (bvadd base (bvmul off (_ bv4 64))))
      (define-fun again () (_ BitVec 64) (bvadd base (bvshl off (_ bv2 64))))
    """
    formulas = {
        "return_pointer": "(distinct slot again)",
        "negative_entry": "(and (= other (_ bv0 64)) (distinct other again))",
    }
    for size in (16, 32):
        first = f"(bvadd (bvadd base off) (bvneg (_ bv{size} 64)))"
        final = f"(bvadd base (bvadd off ((_ sign_extend 32) (bvneg (_ bv{size} 32)))))"
        formulas[f"fold_{size}"] = f"(distinct {first} {final})"
        formulas[f"negative_{size}"] = (
            f"(xor (= {first} other) (= (bvadd {final} (_ bv1 64)) other))")
    results = {}
    try:
        for name, bad in formulas.items():
            query = declarations + f"(assert {bad})(check-sat)"
            answer = solver.run(solver.ctx, query.encode()).decode().strip()
            require(answer == ("sat" if name.startswith("negative_") else "unsat"), name, answer)
            results[name] = answer
    finally:
        solver.close()
    return results


def frame_rules(image, guard):
    elf = ELFFile(BytesIO(image))
    index = dict(unwind.index(elf))
    base, info = unwind._info(elf)
    out = {}
    for name, (lo, hi) in FRAMES.items():
        rx(elf, lo, hi)
        frame = info._parse_entry_at(index[lo]-base)
        require(frame["initial_location"] == lo and frame["address_range"] == hi-lo,
                "insertion frame", name)
        _, start, end, hit, _ = guard[name]
        rules = [unwind._state(frame, pc) for pc in (*range(start, end+1), hit)]
        require(all(rule == rules[0] for rule in rules), "changed recovery state", name)
        out[name] = dict(cfa=rules[0][0], lsda=frame.lsda_pointer)
        body = list(DIS.disasm(image[lo:hi], lo))
        require(body and body[-1].address+body[-1].size == hi, "truncated insertion", name)
        for i in body:
            if i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL):
                op = i.operands[0]
                if op.type == X86_OP_IMM:
                    require(not start < op.imm < end, "direct interior entry", hex(i.address))
                else:
                    require(i.group(CS_GRP_CALL), "indirect branch in insertion", hex(i.address))
    return out


def local_contract(stock, candidate):
    """Also compare the rest of each helper, including allocation bodies."""
    for name, (_, start, end, hit, _) in SITES.items():
        lo, hi = FRAMES[name]
        require(candidate[start:end] == PATCH[name], "unexpected in-place bytes", name)
        require(candidate[lo:start] == stock[lo:start] and candidate[end:hi] == stock[end:hi],
                "another change in helper", name)
        if name == "insert_key":
            for image in (stock, candidate):
                require(take(DIS, image, 0xa2b2da, "lea rax, [rbx + r8*4]",
                             "lea rcx, [rbx + r15*4]", "cmp rax, rcx") == start, "computed slot")
                require(take(DIS, image, 0xa2b396, "lea rax, [rbx + r8*4]") == hit,
                        "redundant calculation")
                take(DIS, image, hit, "add rsp, 8", "pop rbx")
            require(take(DIS, stock, start, "je 0xa2b396") == end and
                    take(DIS, candidate, start, "je 0xa2b39a") == end, "conditional rejoin")
        else:
            dst, addr, off, cmp = ("rbx", "r12 + rax", "0x20", "r14, rbx") if name == "insert_link" else (
                "rbp", "rdx + r9", "0x10", "rax, rbp")
            require(take(DIS, stock, start, f"lea {dst}, [{addr}]", f"add {dst}, -{off}") == end,
                    "address computation", name)
            require(take(DIS, candidate, start, f"lea {dst}, [{addr} - {off}]") == end,
                    "folded address", name)
            for image in (stock, candidate):
                take(DIS, image, end, "cmp " + cmp)


def instructions(stock, candidate):
    if not __debug__:
        raise RuntimeError("validation requires Python assertions")
    require(sha256(stock).hexdigest() == ORIGINAL, "original identity")
    local_contract(stock, candidate)
    # All earlier padding, exception tables, load sites and CALLs are
    # retained. The independent baseline can have additional unrelated
    # fast paths outside the insertion frames.
    original, actual = [ELFFile(BytesIO(x)) for x in (stock, candidate)]
    for name in (".eh_frame", ".gcc_except_table"):
        a, b = [elf.get_section_by_name(name) for elf in (original, actual)]
        require(a.header == b.header and a.data() == b.data(), "altered unwind data", name)
    for lo, hi in ((0xa2b3a9, 0xa2b3b0), (0xa2b555, 0xa2b560), (0xa2ae3b, 0xa2ae5f),
                   (0xa2aef2, 0xa2af16), (0xa37d20, 0xa37d51), (0xa2b113, 0xa2b13a)):
        require(stock[lo:hi] == candidate[lo:hi], "altered padding or caller", hex(lo))
    # The key shortcut requires the earlier LEA. Include the full block
    # in the incoming-branch test so even a jump directly to JE is rejected.
    guard = SITES | {"insert_key": ("exact_insert", 0xa2b2da, 0xa2b2eb, 0xa2b39a, 0xa2b2eb)}
    frames = frame_rules(stock, guard)
    require(frame_rules(candidate, guard) == frames, "frame or landing pad difference")
    entries = {name: serial_vectors.incoming(data, {}, other=guard)
               for name, data in (("stock", stock), ("candidate", candidate))}
    return dict(frames=frames, entries=entries)


def damage(stock, candidate):
    altered = bytearray(candidate)
    results = []
    for _, start, end, *_ in SITES.values():
        for pos in range(start, end):
            altered[pos] ^= 1
            try:
                local_contract(stock, altered)
            except ValueError:
                results.append(hex(pos))
            else:
                raise ValueError("undetected insertion mutation", hex(pos))
            altered[pos] ^= 1
    return results


def arithmetic_controls(stock, candidate):
    """Compare one concrete equality at each fold, before any stack read.

    Change the signed displacement by one or jump past ADD RSP,8. Execute
    only the register-only region and observe the resulting state.
    """
    def run(image, start, end, state, corrupt=None):
        page = start & ~4095
        vm = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        vm.mem_map(blocks.B+page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        vm.mem_write(blocks.B+page, image[page:page+4096])
        if corrupt:
            pc, increment = corrupt
            vm.mem_write(blocks.B+pc, bytes([image[pc]+increment]))
        for k, value in state.items():
            vm.reg_write(blocks.REG[k], value)
        vm.emu_start(blocks.B+start, blocks.B+end, count=12)
        registers = {k: vm.reg_read(r) for k, r in blocks.REG.items()}
        require(registers["rip"] == blocks.B+end, "fragment exit")
        return registers

    results = {}
    for name, (_, start, finish, *_) in SITES.items():
        state = blocks.registers(Random(27144646))
        if name == "insert_key":
            begin, end = 0xa2b2da, 0xa2b39e
            state["r15"] = state["r8"]
            fault = start+2, 4
        else:
            begin, end = start, finish+3
            if name == "insert_link":
                state.update(rax=32, r14=state["r12"])
            else:
                state.update(r9=16, rax=state["rdx"])
            fault = start+4, 1
        original = run(stock, begin, end, state)
        unchanged = run(candidate, begin, end, state)
        damaged = run(candidate, begin, end, state, fault)
        require(original == unchanged, "arithmetic divergence", name)
        changed = [k for k in damaged if original[k] != damaged[k]]
        require(("rsp" if name == "insert_key" else "eflags") in changed,
                "missing dynamic control", name)
        results[name] = changed
    return results


def apply(folder, baseline):
    """Build independent sections, with no new frames or executable segment."""
    folder.mkdir(mode=0o700, parents=True)
    asm = Path(__file__).resolve().parents[1]/"patches/exact_insert.S"
    script = ["insert_key_hit = 0xa2b39a;", "SECTIONS {"]
    for name, (_, start, *_) in SITES.items():
        script.append(f".site_{name} {start:#x} : {{ KEEP(*(.site_{name})) }}")
    script += ["/DISCARD/ : { *(.note.GNU-stack) *(.comment) }", "}"]
    (folder/"insert.ld").write_text("\n".join(script)+"\n")
    subprocess.run(["gcc", "-c", "-fPIC", asm, "-o", "insert.o"], cwd=folder, check=True)
    subprocess.run(["ld", "--build-id=none", "--no-undefined", "-T", "insert.ld", "-o",
                    "insert.elf", "insert.o"], cwd=folder, check=True)
    elf = ELFFile(BytesIO((folder/"insert.elf").read_bytes()))
    candidate = bytearray(baseline)
    for name, (_, start, end, *_) in SITES.items():
        section = elf.get_section_by_name(".site_"+name)
        require(section["sh_addr"] == start and section.data() == PATCH[name] and
                section.data_size == end-start, "unexpected assembled section", name)
        candidate[start:end] = section.data()
    return bytes(candidate)


def verify(stock, candidate, *, parent=None):
    from . import insert_events
    structure = instructions(stock, candidate)
    result = dict(stock=ORIGINAL, candidate=sha256(candidate).hexdigest(), structure=structure)
    if parent is not None:
        expected = bytearray(parent)
        changed = 0
        for name, (_, a, b, *_) in SITES.items():
            require(parent[a:b] == stock[a:b], "unexpected parent", name)
            expected[a:b] = PATCH[name]
            changed += sum(x != y for x, y in zip(parent[a:b], candidate[a:b], strict=True))
        require(candidate == expected, "unrelated image edits")
        result.update(parent=sha256(parent).hexdigest(), changed_bytes=changed)
    cuts = insert_events.publications(stock)
    require(cuts == dict(copy=2, scaled=2, merge=2, link=2,
                         filter_second_amount=71, retain_second_amount=71), "stock publication cut")
    require(cuts == insert_events.publications(candidate), "descriptor publication")
    result.update(proof=proof(), negative=damage(stock, candidate),
                  arithmetic_controls=arithmetic_controls(stock, candidate),
                  differential=insert_events.verify(stock, candidate), publications=cuts)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--prior", type=Path)
    args = parser.parse_args()
    stock = args.original.read_bytes()
    require(sha256(stock).hexdigest() == ORIGINAL, "original identity")
    parent = args.base.read_bytes() if args.base else stock
    for lo, hi in FRAMES.values():
        require(stock[lo:hi] == parent[lo:hi], "unverified insertion input")
    candidate = apply(args.folder, parent)
    report = verify(stock, candidate, parent=parent)
    if args.prior:
        from . import insert_events
        image = args.prior.read_bytes()
        report["prior"] = dict(image=sha256(image).hexdigest(),
                               publications=insert_events.publications(image))
    (args.folder/"insert.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
    out = args.folder/"stellaris"
    with out.open("xb") as stream:
        stream.write(candidate)
    out.chmod(0o500)
    print(report["candidate"], report["differential"]["counts"])
