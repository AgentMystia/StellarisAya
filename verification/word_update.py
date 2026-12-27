"""Exact full-word update in Linux 27144646, with a whole-caller comparison."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from random import Random
from struct import pack, pack_into
from tempfile import TemporaryDirectory

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL, inplace, unwind
from . import fixed_predicates, inplace_closure, serial_vectors
from .blocks import B, REG, SP, HEAP, q, registers
from .compact_roots import DIS
from .mutation_refinement_roots import compare_flags, rx, STATUS
from .root_flow import require, take


START, LOOP, NEXT, END = 0x34aa210, 0x34aa330, 0x34aa363, 0x34aa3cc
SITES = {"word_update": ("word_update", LOOP+2, NEXT, LOOP, NEXT)}
FLAGS = {"O": ("-DKEEP_MULTIPLIES",), "R": (),
         "A": ("-DKEEP_MULTIPLIES", "-DCOMBINE_ADD"), "B": ("-DCOMBINE_ADD",)}
STEPS = {"N": ("-DSTEP_MATCH",), "T": ("-DSTEP_MATCH","-DREMAKE_FLAGS")}
MASK = (1 << 32)-1
EXIT, TOP, RO = B+START-1, HEAP+8192, HEAP+12288
RSP = SP-8


def digest(data):
    return sha256(data).hexdigest()


def assemble(folder, variant):
    definitions = {"word_update": ("word_update.S", SITES)}
    return inplace.compile_blocks(folder, ["word_update"], flags=(FLAGS|STEPS)[variant],
                                  definitions=definitions)


def proof():
    """All the reads, writes and jumps outside this iteration are unchanged."""
    solver = fixed_predicates.Solver()
    results = {}

    def prove(label, model, inequality, expected="unsat"):
        text = "(reset)(set-option :timeout 5000)(set-logic QF_BV)" + model
        answer = solver.run(solver.ctx, (text+f"(assert {inequality})(check-sat)").encode())
        answer = answer.decode().strip()
        require(answer == expected, label, expected, answer)
        results[label] = answer

    try:
        # (x*C)*2^15 = x*(C*2^15) in Z/(2^32). Separate this
        # identity from the shift/OR identity on an arbitrary product.
        require((0xcc9e2d51 << 15) & MASK == 0x16a88000, "upper product")
        model = """
          (declare-const x (_ BitVec 32))
          (define-fun p () (_ BitVec 32) (bvmul x #xcc9e2d51))
          (define-fun z () (_ BitVec 64) ((_ zero_extend 32) x))
          (define-fun base () (_ BitVec 64) (bvadd z (bvshl z (_ bv2 64))))
          (define-fun disp () (_ BitVec 64) (bvneg (_ bv430675100 64)))
          (define-fun rotated () (_ BitVec 32) ((_ rotate_left 15) x))"""
        prove("second multiply", model, """
          (distinct (bvmul x #x16a88000) (bvshl p (_ bv15 32)))""")
        prove("rotate", model, """
          (distinct (bvor (bvlshr x (_ bv17 32)) (bvshl x (_ bv15 32))) rotated)""")
        prove("effective address", model, """
          (distinct ((_ extract 31 0) (bvadd base disp))
                    (bvadd ((_ extract 31 0) base) #xe6546b64))""")
        prove("wrong rotation", model, "(distinct rotated ((_ rotate_left 14) x))", "sat")
        prove("wrong displacement", model, """
          (distinct ((_ extract 31 0) (bvadd base disp))
                    (bvadd ((_ extract 31 0) base) #xe6546b65))""", "sat")
        # On a normal entry, ECX is the number of bytes remaining after
        # the prefix. A signed value < 4 bypasses this loop. R10 is
        # RDX + (ECX & ~3), reducing modulo 2^64.
        pointer = """
          (declare-const a (_ BitVec 64)) (declare-const e (_ BitVec 64))
          (define-fun d () (_ BitVec 64) (bvsub e a))
          (define-fun b () (_ BitVec 64) (bvadd a (_ bv4 64)))
          (define-fun rem () (_ BitVec 64) (bvsub e b))
          (define-fun aligned ((n (_ BitVec 64))) Bool (= ((_ extract 1 0) n) #b00))"""
        prove("entry distance", pointer+"""
          (declare-const n (_ BitVec 32))
          (assert (and (bvsge n (_ bv4 32))
                       (= e (bvadd a ((_ sign_extend 32) (bvand n #xfffffffc))))))""",
          "(or (not (aligned d)) (bvult d (_ bv4 64)) (bvugt d (_ bv2147483644 64)))")
        prove("decreasing distance", pointer+"""
          (assert (and (aligned d) (bvuge d (_ bv4 64)) (bvult b e)))""",
          "(or (not (aligned rem)) (bvuge rem d) (bvult rem (_ bv4 64)))")
    finally:
        solver.close()
    return results


def body(image, label):
    if label in STEPS:
        pc=take(DIS,image,LOOP,"mov eax, dword ptr [rdx]", "imul ebx, eax, 0xcc9e2d51")
        first=bytes.fromhex("660f1f440000")
        last=bytes.fromhex("6690" if label=="N" else "85db")
        require(image[pc:pc+11]==first+bytes.fromhex("c1c30f")+last,
                "unexpected equal-step block",label)
        seq=list(DIS.disasm(image[pc:pc+11],pc))
        require([(i.size,i.mnemonic) for i in seq]==[(6,"nop"),(3,"rol"),
                (2,"nop" if label=="N" else "test")],"unexpected steps")
        require(take(DIS,image,pc+11,"imul eax, ebx, 0x1b873593","xor eax, r11d",
                     "rol eax, 0xd","lea r11d, [rax + rax*4]","add r11d, 0xe6546b64",
                     "add rdx, 4","cmp rdx, r10",f"jb {LOOP:#x}")==NEXT,"target")
        return dict(loop=13,exit_padding=0)
    rotate = ["rol ebx, 0xf"] if label in ("R", "B") else [
        "imul eax, eax, 0x16a88000", "shr ebx, 0x11", "or ebx, eax"]
    add = ["lea r11d, [rax + rax*4 - 0x19ab949c]"] if label in ("A", "B") else [
        "lea r11d, [rax + rax*4]", "add r11d, 0xe6546b64"]
    ops = ["mov eax, dword ptr [rdx]", "imul ebx, eax, 0xcc9e2d51", *rotate,
           "imul eax, ebx, 0x1b873593", "xor eax, r11d", "rol eax, 0xd", *add,
           "add rdx, 4", "cmp rdx, r10", f"jb {LOOP:#x}"]
    pc = take(DIS, image, LOOP, *ops)
    if label != "O":
        nop, = DIS.disasm(image[pc:NEXT], pc)
        require(nop.mnemonic == "nop" and pc+nop.size == NEXT, "exit padding")
    else:
        require(pc == NEXT, "original length")
    return dict(loop=len(ops), exit_padding=NEXT-pc)


def frame(image):
    elf = ELFFile(BytesIO(image))
    rx(elf, START, END)
    base, info = unwind._info(elf)
    fde = info._parse_entry_at(dict(unwind.index(elf))[START]-base)
    require(fde["initial_location"] == START and START+fde["address_range"] == END and
            not fde.lsda_pointer, "parent exposure")
    state = unwind._state(fde, LOOP)
    require(all(unwind._state(fde, p) == state for p in range(LOOP, NEXT)), "frame change")
    seq = list(DIS.disasm(image[START:END], START))
    require(seq[-1].address+seq[-1].size == END, "short decode")
    for i in seq:
        require(not i.group(CS_GRP_CALL), "unexpected parent call")
        if i.group(CS_GRP_JUMP):
            dest = i.operands[0]
            require(dest.type == X86_OP_IMM and not LOOP < dest.imm < NEXT,
                    "other loop entrance", hex(i.address))
    return state


def shape(raw, image, label, *, combined=False):
    require(digest(raw) == ORIGINAL and label in FLAGS|STEPS, "build or variant")
    left, right = (START, END) if combined else (0, len(raw))
    require(len(raw) == len(image) and raw[left:LOOP+2] == image[left:LOOP+2] and
            raw[NEXT:right] == image[NEXT:right], "other unverified changes")
    require(frame(raw) == frame(image), "unwind mismatch")
    require(take(DIS, raw, 0x34aa314, "lea r9d, [rcx + 3]", "test ecx, ecx",
                 "cmovns r9d, ecx", "and r9d, 0xfffffffc", "cmp ecx, 4", f"jl {NEXT:#x}",
                 "movsxd r10, r9d", "add r10, rdx", "nop dword ptr [rax]") == LOOP, "entry")
    take(DIS, raw, NEXT, "sub ecx, r9d", "je 0x34aa3ba")
    body(raw, "O")
    return body(image, label)


def closure(raw):
    """Check the unchanged exterior for transfers into the interval."""
    require(__debug__ and digest(raw) == ORIGINAL, "disabled checks or unknown image")
    return dict(incoming=serial_vectors.incoming(raw, {}, other=SITES),
                frames=inplace_closure.frames(raw, SITES),
                data=inplace_closure.data_references(raw, SITES))


def rol(v, n):
    return ((v << n) | (v >> (32-n))) & MASK


def iteration(image, label):
    """Observe the exact register state before the next read or suffix."""
    vm = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
    page = LOOP & ~4095
    vm.mem_map(B+page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    vm.mem_write(B+page, image[page:page+4096])
    vm.mem_map(HEAP, 4096, uc.UC_PROT_READ)
    rng = Random(27144646)
    count = body(image, label)["loop"]
    edges = Counter()
    for i in range(256):
        w = [0, 1, MASK, MASK-1, 1 << 31, (1 << 31)-1, 0x55555555, 0xaaaaaaaa,
             rng.getrandbits(32)][min(i, 8)]
        ptr = HEAP+i
        limit = [ptr+4, ptr+5, ptr+3, rng.getrandbits(64)][i%4]
        vm.mem_write(ptr, pack("<I", w))
        state = registers(rng) | dict(rdx=ptr, r10=limit)
        state["eflags"] |= rng.getrandbits(16) & (STATUS | 0x400)
        for k, v in state.items():
            vm.reg_write(REG[k], v)
        vm.emu_start(B+LOOP, 0, count=count)
        pc = vm.reg_read(REG["rip"])
        if pc != B+LOOP and label not in ("O",*STEPS):
            vm.emu_start(pc, 0, count=1)
        updated = ptr+4
        product = rol(w*0xcc9e2d51 & MASK, 15)
        intermediate = rol((state["r11"] ^ (product*0x1b873593)) & MASK, 13)
        result = (intermediate*5 + 0xe6546b64) & MASK
        expected = state | dict(rax=intermediate, rbx=product, r11=result, rdx=updated,
                eflags=(state["eflags"] & ~STATUS) | compare_flags(updated, limit),
                rip=B+(LOOP if updated < limit else NEXT))
        actual = {k: vm.reg_read(r) for k, r in REG.items()}
        require(actual == expected, "step registers", label, i,
                [key for key in actual if actual[key] != expected[key]])
        edges["again" if updated < limit else "done"] += 1
    return dict(edges)


def model(initial, a, b, src, n, publish=None):
    """Byte-stream oracle for finite accessible inputs, including aliases."""
    mem, events = bytearray(initial), []

    def read(p, size):
        value = int.from_bytes(mem[p:p+size], "little")
        events.append((uc.UC_MEM_READ, HEAP+p, size, value))
        return value

    def write(p, value):
        events.append((uc.UC_MEM_WRITE, HEAP+p, 4, value))
        pack_into("<I", mem, p, value)

    def update(h, word):
        m = rol((word*0xcc9e2d51) & MASK, 15)*0x1b873593 & MASK
        return (rol(h ^ m, 13)*5+0xe6546b64) & MASK, m

    h, buf = read(a, 4), read(b, 4)
    used = buf & 3
    # A completed leading partial word leaves the mixed value in the
    # residual register. Complete dword iterations leave it alone.
    while used and n:
        buf = (read(src, 1) << 24) | (buf >> 8)
        used, src, n = (used+1) & 3, src+1, n-1
        if not used:
            h, buf = update(h, buf)
    for number in range(n//4):
        if publish and publish[0] == number:
            _, p, val = publish
            pack_into("<I", mem, p, val)
        h, _ = update(h, read(src, 4))
        src += 4
    for _ in range(n % 4):
        buf = (read(src, 1) << 24) | (buf >> 8)
        src += 1
        used += 1
    write(a, h)
    write(b, (buf & 0xffffff00) | used)
    return bytes(mem), events


class Parent:
    def __init__(self, image):
        vm = self.vm = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        vm.ctl_exits_enabled(True)
        vm.ctl_set_exits([EXIT])
        page = START & ~4095
        vm.mem_map(B+page, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        vm.mem_write(B+page, image[page:page+4096])
        vm.mem_map(HEAP, TOP-HEAP)
        vm.mem_map(RO, 4096, uc.UC_PROT_READ)
        vm.mem_map(SP & ~4095, 4096)
        vm.hook_add(uc.UC_HOOK_CODE, self.step, begin=B+LOOP, end=B+LOOP)
        vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.access)
        vm.hook_add(uc.UC_HOOK_MEM_INVALID, self.invalid)
        self.clean = vm.context_save()

    def step(self, vm, pc, size, _):
        if self.publish and self.publish[0] == self.iterations:
            _, p, value = self.publish
            vm.mem_write(HEAP+p, pack("<I", value))
            self.publish = None
        self.iterations += 1

    def access(self, vm, kind, addr, size, value, _):
        if kind == uc.UC_MEM_READ:
            try:
                value = int.from_bytes(vm.mem_read(addr, size), "little")
            except uc.UcError:
                value = None
        else:
            value &= (1 << (8*size))-1
        self.events.append((vm.reg_read(REG["rip"])-B, kind, addr, size, value))

    def invalid(self, vm, kind, addr, size, value, _):
        self.fault = (vm.reg_read(REG["rip"])-B, kind, addr, size)
        return False

    def run(self, state, data, publish=None):
        vm = self.vm
        vm.context_restore(self.clean)
        self.events, self.fault, self.publish, self.iterations = [], None, publish, 0
        vm.mem_write(HEAP, data)
        vm.mem_write(RSP-64, b"\xcc"*64+q(EXIT))
        for k, v in state.items():
            vm.reg_write(REG[k], v)
        try:
            vm.emu_start(B+START, 0, count=100000)
        except uc.UcError as exc:
            require(self.fault and exc.errno in (uc.UC_ERR_READ_UNMAPPED, uc.UC_ERR_WRITE_UNMAPPED,
                    uc.UC_ERR_WRITE_PROT), "other parent fault", exc)
        require(self.publish is None and (self.fault or vm.reg_read(REG["rip"]) == EXIT),
                "unfinished parent")
        return (tuple(vm.reg_read(v) for v in REG.values()), self.events, self.fault,
                bytes(vm.mem_read(HEAP, len(data))), bytes(vm.mem_read(RSP-64, 72)),
                self.iterations)


def compare(images):
    rng = Random(27144646)
    engines = {k: Parent(v) for k, v in images.items()}
    counts, faults = Counter(), Counter()

    def run(n, used, a=32, b=64, p=256, *, publish=None, category="normal"):
        data = bytearray(rng.randbytes(TOP-HEAP))
        if 0 <= b <= len(data)-4:
            data[b] = (data[b] & 252) | used
        data = bytes(data)
        state = registers(rng) | dict(rsp=RSP, rdi=HEAP+a, rsi=HEAP+b, rdx=HEAP+p,
                                      rcx=(rng.getrandbits(32)<<32) | (n & MASK))
        state["eflags"] |= rng.getrandbits(16) & 0xcd5
        original = engines["O"].run(state, data, publish)
        for key, engine in engines.items():
            if key != "O":
                actual = engine.run(state, data, publish)
                require(actual == original, "parent mismatch", key, n, used, a, b, p,
                        [j for j in range(len(actual)) if original[j] != actual[j]])
        if original[2]:
            counts["fault"] += 1
            faults[hex(original[2][0])] += 1
        else:
            counts[category] += 1
            if category != "stack" and n >= 0:
                expected, events = model(data, a, b, p, n, publish)
                shared = [ev[1:] for ev in original[1] if HEAP <= ev[2] < TOP]
                require(expected == original[3] and shared == events,
                        "independent byte comparison", n, used, a, b, p)

    for used in range(4):
        for n in (*range(36), 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 1024):
            for offset in range(4):
                run(n, used, p=256+offset)
        for overlap in range(-4, 5):
            for n in (0, 3, 8, 17, 64):
                run(n, used, 512+overlap, 512, 509, category="alias")
        for j in range(4):
            for target in (32, 64, 256, 260, 264, 267):
                run(24, used, publish=(j, target, rng.getrandbits(32)), category="publication")
        for prefix in range(32):
            run(32, used, p=8192-prefix)
        for n in (-(1 << 31), -65, -4, -3, -1, (1 << 31)-1):
            run(n, used, p=8180, category="signed")
        for target in (RSP-16-HEAP, RSP-8-HEAP):
            run(16, used, a=target, category="stack")
            run(16, used, b=target, category="stack")
            run(16, used, p=target, category="stack")
    for target in (8192, RO-HEAP):
        run(16, 0, a=target)
        run(16, 0, b=target)
    require(set(faults) >= {"0x34aa212", "0x34aa215", hex(LOOP), "0x34aa3bc", "0x34aa3c7"},
            "missing fault paths", faults)
    return dict(counts=dict(counts), fault_pcs=dict(faults))


def negative(raw, candidate):
    ops = list(DIS.disasm(candidate[LOOP:NEXT], LOOP))
    rol_op, = [i for i in ops if i.mnemonic == "rol" and i.op_str.startswith("ebx,")]
    lea, = [i for i in ops if i.mnemonic == "lea"]
    add, = [i for i in ops if i.mnemonic == "add" and i.op_str.startswith("rdx,")]
    constant = lea if lea.disp_size else next(i for i in ops if i.mnemonic == "add"
                                             and i.op_str.startswith("r11d,"))
    rng = Random(27144646)
    data = bytearray(rng.randbytes(TOP-HEAP))
    data[64] = 0
    state = registers(rng) | dict(rsp=RSP, rdi=HEAP+32, rsi=HEAP+64, rdx=HEAP+256, rcx=16)
    old = Parent(raw).run(state, bytes(data))
    out = {}
    for name, op, pos in (("rotation", rol_op, rol_op.imm_offset),
                          ("constant", constant, constant.disp_offset or constant.imm_offset),
                          ("stride", add, add.imm_offset)):
        guest = Parent(candidate)
        p = op.address+pos
        guest.vm.mem_write(B+p, bytes([candidate[p] ^ 1]))
        wrong = guest.run(state, bytes(data))
        require(old[3] != wrong[3], "mutant did not change parent writes", name)
        out[name] = dict(pc=hex(op.address), changed=sum(x != y for x, y in zip(old[3], wrong[3])))
    return out


def verify(raw, candidate, label="R", *, combined=True):
    return dict(shape=shape(raw, candidate, label, combined=combined), proof=proof(),
                iteration=iteration(candidate, label),
                parent=compare({"O": raw, label: candidate}),
                negative=negative(raw, candidate) if label in ("R", "B",*STEPS) else {})


def experiment(raw, folder):
    folder.mkdir(mode=0o700, parents=True)
    images, details = {}, {}
    for label in FLAGS:
        with TemporaryDirectory(dir=folder) as tmp:
            chunks = assemble(Path(tmp), label)
            data, _ = inplace.replace(raw, chunks)
        if label == "O":
            require(raw == data, "control assembly")
            data = raw
        details[label] = shape(raw, data, label) | dict(image=digest(data), parent=digest(data[START:END]),
                                                      iteration=iteration(data, label))
        images[label] = data
        (folder/(label+".parent")).write_bytes(data[START:END])
    report = dict(variants=details, proof=proof(), parent=compare(images), closure=closure(raw),
                  negative=negative(raw, images["B"]))
    (folder/"proof.json").write_text(json.dumps(report, indent=1, sort_keys=True)+"\n")
    return report


if __name__ == "__main__":
    args = ArgumentParser(description=__doc__)
    args.add_argument("original", type=Path)
    args.add_argument("folder", type=Path)
    opts = args.parse_args()
    print(json.dumps(experiment(opts.original.read_bytes(), opts.folder), indent=1))
