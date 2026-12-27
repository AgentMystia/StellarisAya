"""One in-place AND context guard, retaining the real calls and both cleanup paths."""
from bisect import bisect_right
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import subprocess

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as U

from patcher import ORIGINAL, V21B, unwind
from . import call_equivalence, fixed_predicates, serial_vectors, trigger_entry, trigger_flow
from .blocks import B, REG, SP, q

check, dis = trigger_flow.check, call_equivalence.dis
ENTRY, SITE, AFTER, CONTEXT = 0x124AE10, 0x124AE7E, 0x124AE87, 0x124AEA0
PATCH = bytes.fromhex("48 09 c8 0f 85 19 00 00 00")


def proof():
    """The two inputs are independent. The saved string may be any 64-bit word."""
    terms = """
    (reset) (set-logic QF_BV)
    (declare-const c (_ BitVec 8))
    (declare-const p (_ BitVec 64))
    (declare-const slot (_ BitVec 64))
    (define-fun z () (_ BitVec 64) (_ bv0 64))
    (define-fun f () (_ BitVec 64) ((_ zero_extend 56) c))
    (define-fun enabled () Bool (distinct c #x00))
    (define-fun slow () Bool (or enabled (distinct p z)))
    (define-fun combined () (_ BitVec 64) (bvor p f))
    (define-fun original () (_ BitVec 64) (ite enabled slot p))
    (define-fun after () (_ BitVec 64) (ite enabled slot combined))
    """
    claims = {
        "same_choice": "(xor slow (distinct combined z))",
        # TEST and OR have the same CF=OF=0 and SF/ZF/PF from their result.
        "direct_value_and_flags": "(and (not slow) (distinct combined (bvand p p)))",
        "same_context_store": "(and slow (distinct original after))",
        "preserved_when_no_selection": "(and (not enabled) (distinct p combined))",
        "negative_low_width": "(and slow (= ((_ extract 31 0) combined) #x00000000))",
        "negative_xor": "(and slow (= (bvxor p f) z))",
        "negative_rcx": "(and slow (distinct original (ite (= ((_ extract 7 0) combined) #x00) p slot)))",
        # The register itself can differ until the CMOV. A valid caller
        # stack, including its earlier successful store, is essential.
        "negative_midpoint": "(and slow (distinct p combined))",
    }
    results = {}
    solver = fixed_predicates.Solver()
    try:
        for key, predicate in claims.items():
            text = terms + f"(assert {predicate})(check-sat)"
            status = solver.run(solver.ctx, text.encode()).decode().strip()
            check(status == ("sat" if key.startswith("negative_") else "unsat"), key, status)
            results[key] = status
    finally:
        solver.close()
    return results


def frame_at(elf):
    hdr = unwind.index(elf)
    base, info = unwind._info(elf)
    entry, address = hdr[bisect_right(hdr, (SITE, 1 << 40))-1]
    frame = info._parse_entry_at(address-base)
    check(frame["initial_location"] == entry == ENTRY, "AND frame")
    for pc, expected in ((0x124AE90, None), (0x124AEB5, 0x124AF47)):
        check(trigger_flow.landing(elf.stream.getvalue(), frame, pc+2) == expected,
              "AND exception table", hex(pc))
    end = ENTRY+frame["address_range"]
    rules = [unwind._state(frame, pc) for pc in range(SITE, AFTER)]
    check(all(r == rules[0] for r in rules) and rules[0][0] == 80, "guard frame")
    return end, rules[0]


def instructions(raw, candidate):
    """No other edited byte in the entire AND evaluator or alternate local entry."""
    check(sha256(raw).hexdigest() == ORIGINAL, "original identity")
    extents = [frame_at(ELFFile(BytesIO(image))) for image in (raw, candidate)]
    check(extents[0] == extents[1], "frame extent/recovery")
    end, _ = extents[0]
    check(raw[ENTRY:SITE] == candidate[ENTRY:SITE] and raw[AFTER:end] == candidate[AFTER:end],
          "other AND edit")
    check(candidate[SITE:AFTER] == PATCH, "wrong in-place guard")
    trigger_flow.expect(dis, raw, (
        (0x124AE36, ("lea rax, [rdi + 0x10]", "mov qword ptr [rsp + 0x10], rax")),
        (0x124AE6E, ("mov rax, qword ptr [rbp + 0x78]", "mov rbx, qword ptr [rax + r14*8]",
                     "movzx ecx, byte ptr [rbp + 8]", "mov rax, qword ptr [rbp + 0x28]",
                     "test cl, cl", "jne 0x124aea0", "test rax, rax", "jne 0x124aea0")),
        (AFTER, ("mov rax, qword ptr [rbx]", "mov rdi, rbx", "mov rsi, r15",
                 "call qword ptr [rax + 0x10]")),
        (CONTEXT, ("test cl, cl", "cmovne rax, qword ptr [rsp + 0x10]",
                   "mov qword ptr [rbx + 0x28], rax", "mov rax, qword ptr [rbx]",
                   "mov rdi, rbx", "mov rsi, r15", "call qword ptr [rax + 0x10]")),
    ))
    trigger_flow.expect(dis, candidate, ((SITE, ("or rax, rcx", "jne 0x124aea0")),))
    for data in (raw, candidate):
        ins = list(dis.disasm(data[ENTRY:end], ENTRY))
        check(ins[-1].address + ins[-1].size == end, "AND partial decode")
        for i in ins:
            if i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL):
                op = i.operands[0]
                if op.type == X86_OP_IMM:
                    check(not 0x124AE76 < op.imm < AFTER, "interior branch", hex(i.address))
                else:
                    check(i.group(CS_GRP_CALL), "unknown local target")
    return end


PARENT, CHILD, SCOPE, VECTOR = (trigger_entry.PARENT, trigger_entry.CHILD,
                                trigger_entry.SCOPE, trigger_entry.LIST)
ALWAYS, TABLE = 0x2D83EC0, 0x4731F30
SECOND = CHILD + 0x400
LEFT, RIGHT = 0x124AE90, 0x124AEB5
START_SP = SP-8


class Run:
    def __init__(self, image):
        self.guest = g = trigger_entry.machine(image, (TABLE,))
        g.enter, g.exits = B+ENTRY, [B+0x124AF46]
        g.uc.ctl_set_exits(g.exits)
        g.uc.hook_add(U.UC_HOOK_MEM_WRITE | U.UC_HOOK_MEM_READ, self.access)
        for pc in (LEFT, RIGHT, ALWAYS, 0x124AE7A):
            g.uc.hook_add(U.UC_HOOK_CODE, self.observe, begin=B+pc, end=B+pc)

    def access(self, u, kind, addr, width, value, unused):
        if kind == U.UC_MEM_READ:
            value = int.from_bytes(u.mem_read(addr, width), "little")
        self.events.append((kind, addr, width, value & ((1 << (8*width))-1)))

    def observe(self, u, pc, size, unused):
        if pc-B == 0x124AE7A:
            if self.change:
                u.mem_write(PARENT+0x28, q(self.change))
                self.change = None
            return
        self.calls.append({k: u.reg_read(r) for k, r in REG.items()})

    def run(self, flag, pointer, first, second, change=None):
        u = self.guest.uc
        self.change, self.events, self.calls = change, [], []
        u.mem_write(PARENT+8, bytes([flag]))
        u.mem_write(PARENT+0x28, q(pointer))
        u.mem_write(PARENT+0x78, q(VECTOR))
        u.mem_write(PARENT+0x84, struct.pack("<I", 2))
        u.mem_write(VECTOR, q(CHILD)+q(SECOND))
        for obj, answer in ((CHILD, first), (SECOND, second)):
            u.mem_write(obj, q(B+TABLE))
            u.mem_write(obj+0x28, q(0))
            u.mem_write(obj+0x210, bytes([answer]))
        u.mem_write(START_SP-1024, b"\xa5"*1024)
        regs = {k: 0x22880000 + j for j, k in enumerate(REG) if k != "rip"}
        regs.update(rsp=START_SP, eflags=0x202, rdi=PARENT, rsi=SCOPE)
        self.guest.run(regs)
        check(self.change is None, "missing publication")
        final = {k: u.reg_read(r) for k, r in REG.items()}
        check(final["rsp"] == START_SP and all(final[k] == regs[k] for k in
              ("rbx", "r12", "r13", "r14", "r15", "rbp")), "frame recovery")
        return dict(calls=self.calls, events=self.events, final=final,
                    residue=bytes(u.mem_read(START_SP-1024, 1024)))


def compare(raw, candidate):
    pair = Run(raw), Run(candidate)
    count = callbacks = 0
    # Include non-Boolean flag bytes and pointers with only high bits set.
    for flag in range(256):
        for pointer in (0, 1 << 32, 0x20000123, (1 << 64)-1):
            first, second = int(pointer != 0x20000123), flag & 1
            a, b = [m.run(flag, pointer, first, second) for m in pair]
            check(a == b, "AND comparison", flag, pointer)
            check(a["final"]["rax"] & 255 == (first & second), "AND result")
            expected = RIGHT if flag or pointer else LEFT
            check(len(a["calls"]) == 2*(first+1) and all(c["rip"] == B+expected
                  for c in a["calls"][::2]), "wrong call site")
            count += 1
            callbacks += 1 + first
    for flag in (0, 1, 0x80, 255):
        for x in (1 << 32, 0xFFFFFFFFFFFFFFFF):
            a, b = [m.run(flag, 0, 1, 1, x) for m in pair]
            check(a == b and a["calls"][0]["rip"] == B+RIGHT, "publication", flag, x)
    return dict(cases=count, callbacks=callbacks, publications=8)


def controls(raw, candidate):
    # Distinct failures in branch direction, width and context selection.
    cases = {
        "invert_jump": (3, bytes.fromhex("0f84"), 0, 0),
        "truncate": (0, bytes.fromhex("66"), 0, 1 << 32),
        "xor": (1, bytes.fromhex("31"), 1, 1),
        "wrong_operand": (2, bytes.fromhex("c1"), 0, 1),
    }
    stock, result = Run(raw), {}
    for name, (off, change, flag, ptr) in cases.items():
        broken = Run(candidate)
        broken.guest.uc.mem_write(B+SITE+off, change)
        a, b = (m.run(flag, ptr, 1, 0) for m in (stock, broken))
        different = [k for k in a if a[k] != b[k]]
        check(different, "mutation escaped", name)
        result[name] = different
    return result


def verify(original, candidate):
    check(__debug__, "requires Python assertions")
    end = instructions(original, candidate)
    span = {"context": ("and", 0x124AE76, AFTER, CONTEXT, AFTER)}
    entries = {name: serial_vectors.incoming(data, {}, other=span)
               for name, data in (("original", original), ("candidate", candidate))}
    return dict(original=ORIGINAL, candidate=sha256(candidate).hexdigest(), end=hex(end),
                direct_entries=entries,
                proof=proof(), samples=compare(original, candidate),
                rejected=controls(original, candidate))


def build(base, folder):
    """Build only this experiment, independently of the installer or other sources."""
    check(sha256(base).hexdigest() in (ORIGINAL, V21B), "unsupported base")
    folder.mkdir(mode=0o700, parents=True)
    source = Path(__file__).resolve().parents[1] / "patches/exact_trigger.S"
    subprocess.run(["gcc", "-c", source, "-o", "guard.o"], cwd=folder, check=True)
    subprocess.run(["ld", f"--defsym=trigger_context_hit={CONTEXT:#x}",
                    f"--section-start=.site_trigger_context={SITE:#x}", "-e", hex(SITE),
                    "guard.o", "-o", "guard.elf"], cwd=folder, check=True)
    linked = ELFFile(BytesIO((folder / "guard.elf").read_bytes()))
    block = linked.get_section_by_name(".site_trigger_context")
    check(block["sh_addr"] == SITE and block.data() == PATCH, "unexpected linked code")
    data = base[:SITE] + block.data() + base[AFTER:]
    path = folder / "stellaris"
    with path.open("xb") as stream:
        stream.write(data)
    path.chmod(0o500)
    return data


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("image", type=Path)
    parser.add_argument("--build-on-image", type=Path, help="new private output folder")
    args = parser.parse_args()
    image = args.image.read_bytes()
    if args.build_on_image:
        image = build(image, args.build_on_image)
    print(json.dumps(verify(args.original.read_bytes(), image), indent=2))
