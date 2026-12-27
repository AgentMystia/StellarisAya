"""Verify lookup_release_hint for an ordinary, private SysV call stack.

The only deleted reads are the relocated read-only bindings and the
unobservable read by RET of its own return word. Check the word itself
after *each* emulated return, including before a later read can fault.
"""
from hashlib import sha256
from io import BytesIO
from itertools import product
from random import Random
from struct import iter_unpack, pack, unpack_from

import capstone as cs
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL
from .blocks import B, END, REG, SP, Guest, q, registers
from .fixed_predicates import Solver
from .mutation_refinement_roots import redirect, require, rx
from .root_flow import take


ENTRY, SITE, MISS, CALL, RET, DONE = (0xe9d740, 0xe9d770, 0xe9d777,
                                     0xe9d77a, 0xe9d77d, 0xe9d786)
BARE, COUNTED = 0xa35030, 0xa2b1d0
TABLES = (0x4561b28, 0x45861b8, 0x44f32a8)
SLOTS = frozenset(t + 0x60 for t in TABLES)
MUTABLE, DYNAMIC_RET, RECURSIVE = 3, 4, 5


def induction():
    """Until the equality exit, the row byte offset cannot return to zero."""
    common = """
      (reset)(set-logic QF_BV)
      (declare-const n (_ BitVec 32)) (declare-const i (_ BitVec 64))
      (declare-const base (_ BitVec 64)) (declare-const table (_ BitVec 64))
      (declare-const rsp (_ BitVec 64)) (declare-const word (_ BitVec 64))
      (define-fun step ((x (_ BitVec 64))) (_ BitVec 64) (bvshl x (_ bv5 64)))
      (define-fun bytes () (_ BitVec 64) (step ((_ sign_extend 32) n)))
      (define-fun rows () (_ BitVec 64) (bvlshr bytes (_ bv5 64)))
      (define-fun next () (_ BitVec 64) (bvadd i (_ bv1 64)))
      (assert (distinct n #x00000000))
      (assert (bvult i rows))
    """
    claims = {
        "first_iteration": "(xor (= (step i) (_ bv0 64)) (= i (_ bv0 64)))",
        "offset_progress": """(or (bvule (step next) (step i))
          (distinct (step next) (bvadd (step i) (_ bv32 64))))""",
        "last_iteration": "(xor (= (step next) bytes) (= next rows))",
        "return_store": "(distinct (bvsub rsp (_ bv8 64)) (bvadd rsp #xfffffffffffffff8))",
        "release_hit": "(distinct (bvadd base (_ bv{} 64)) (bvadd (bvadd base (_ bv{} 64)) (_ bv3 64)))".format(RET, CALL),
    }
    for t in TABLES:
        claims[hex(t)] = f"""(and (= table (bvadd base (_ bv{t} 64)))
            (distinct (bvadd table (_ bv96 64)) (bvadd base (_ bv{t + 96} 64))))"""
    controls = {
        "negative_count": "(and (= n #xffffffff) (bvugt i (_ bv4294967295 64)))",
        "lost_return_word": f"(distinct word (bvadd base (_ bv{RET} 64)))",
        "address_truncation": f"""(and (distinct table (bvadd base (_ bv{TABLES[0]} 64)))
          (= ((_ extract 31 0) table) ((_ extract 31 0) (bvadd base (_ bv{TABLES[0]} 64)))))"""
    }
    solver = Solver()
    report = {}
    try:
        for name, claim in (claims | controls).items():
            query = common + "(assert " + claim + ")(check-sat)"
            result = solver.run(solver.ctx, query.encode()).decode().strip()
            require(result == ("sat" if name in controls else "unsat"), name, result)
            report[name] = result
    finally:
        solver.close()
    return report


def bindings(stock, candidate):
    """The three selected slots are immutable for the life of this mapping."""
    source, target = (ELFFile(BytesIO(img)) for img in (stock, candidate))
    for name in ("PT_DYNAMIC", "PT_GNU_RELRO"):
        left, right = [[p for p in e.iter_segments() if p["p_type"] == name]
                       for e in (source, target)]
        require(len(left) == len(right) == 1 and left[0].header == right[0].header,
                "program header", name)
        require(left[0].data() == right[0].data(), "changed relocation data", name)
    relro = right[0]
    lo = relro["p_vaddr"]
    hi = (lo + relro["p_memsz"]) & ~4095
    rx(target, BARE, BARE+1)
    require(stock[BARE] == candidate[BARE] == 0xc3, "bare RET")
    for slot in SLOTS:
        require(lo <= slot < slot + 8 <= hi, "slot outside complete RELRO pages")
        pos, = target.address_offsets(slot, 8)
        require(pos == slot-4096 and unpack_from("<Q", candidate, pos)[0] == BARE,
                "release slot contents", hex(slot))
    found = set()
    for name in (".rela.dyn", ".rela.plt"):
        a, b = (e.get_section_by_name(name) for e in (source, target))
        require(a.header == b.header and a.data() == b.data(), "changed relocations", name)
        for slot, kind, addend in iter_unpack("<QQq", b.data()):
            if slot in SLOTS:
                require(kind == 8 and addend == BARE and slot not in found,
                        "expected one R_X86_64_RELATIVE", hex(slot))
                found.add(slot)
            elif slot & 7:
                require(all(abs(slot-other) >= 8 for other in SLOTS), "partial slot write")
    require(found == SLOTS, "missing release slot")
    return dict(relro=[hex(lo), hex(hi)], bare=hex(BARE), tables=[hex(t) for t in TABLES])


def expected_block(start):
    """Compare the whole instruction stream, including all displacements."""
    code = bytearray()
    def emit(op):
        code.extend(bytes.fromhex(op))
    def rel(op, addr):
        emit(op)
        code.extend(pack("<i", addr - (start + len(code) + 4)))

    emit("49 8b 3c 1c 48 8b 07")             # current receiver, then vptr
    rel("48 8d 35", TABLES[0])
    emit("48 39 f0 75 1d")                   # uncommon tables at +0x30
    rel("48 8d 35", RET)                    # hit at +0x13
    emit("48 89 74 24 f8 4c 89 fe")          # [RSP-8] = RET, RSI = R15
    emit("48 83 c3 20 49 39 dd 75 d5")       # native ADD, CMP, JNE to start
    rel("e9", DONE)
    rel("48 8d 35", TABLES[1])
    emit("48 39 f0 74 d7")
    rel("48 8d 35", TABLES[2])
    emit("48 39 f0 74 cb")                   # both JE target +0x13
    emit("4c 89 fe 48 85 db")                # RSI = R15, TEST RBX, RBX
    rel("0f 84", MISS)
    emit("49 39 dd")                         # CMP R13, RBX
    rel("e9", MISS)
    return bytes(code)


def shape(stock, candidate):
    require(sha256(stock).hexdigest() == ORIGINAL, "original ELF identity")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    # Both tables and actual receiver dispatch are checked. Nothing beyond
    # the first two native MOVs is overwritten, including call-site metadata.
    elf = ELFFile(BytesIO(candidate))
    rx(elf, ENTRY, 0xe9d7fe)
    require(stock[ENTRY:SITE] == candidate[ENTRY:SITE] and
            stock[MISS:0xe9d7fe] == candidate[MISS:0xe9d7fe], "release caller")
    require(take(md, stock, ENTRY, "push r15", "push r14", "push r13", "push r12",
                 "push rbx", "mov r14, rdi", "movsxd r13, dword ptr [rdi + 0x9c]",
                 "test r13, r13", "je 0xe9d7d1", "mov r15, rsi",
                 "mov r12, qword ptr [r14 + 0x90]", "shl r13, 5", "xor ebx, ebx",
                 "nop dword ptr [rax + rax]") == SITE, "zero count or entry")
    require(take(md, stock, SITE, "mov rdi, qword ptr [r12 + rbx]", "mov rax, qword ptr [rdi]",
                 "mov rsi, r15") == CALL, "callback arguments")
    require(take(md, stock, CALL, "call qword ptr [rax + 0x60]") == RET, "callback return")
    require(take(md, stock, RET, "add rbx, 0x20", "cmp r13, rbx", "jne 0xe9d770") == DONE,
            "continuation")
    if stock[SITE:MISS] == candidate[SITE:MISS]:
        return {"unchanged": True}
    start = redirect(candidate, SITE, MISS)
    expected = expected_block(start)
    rx(elf, start, start+len(expected))
    require(candidate[start:start+len(expected)] == expected, "exact release instructions")
    return dict(block=hex(start), length=len(expected), **bindings(stock, candidate))


class Trace:
    """Execute the release loop from its real prologue through the first pass."""
    owner = END + 0x1100
    pool = END + 0x1300
    objects = END + 0x2000
    indirect = END + 0x4000

    def __init__(self, image):
        vm = self.vm = Guest(image).uc
        vm.ctl_set_exits([B + DONE])
        for slot in SLOTS:
            vm.mem_map((B + slot) & ~4095, 4096, uc.UC_PROT_READ)
            vm.mem_write(B + slot, q(B + BARE))
        vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.access)
        vm.hook_add(uc.UC_HOOK_MEM_INVALID, self.denied)
        vm.hook_add(uc.UC_HOOK_CODE, self.callback, begin=B+COUNTED, end=B+COUNTED)
        self.base = vm.context_save()

    def access(self, vm, kind, address, size, value, _):
        pc = vm.reg_read(REG["rip"]) - B
        if kind == uc.UC_MEM_READ:
            if pc == CALL and address-B in SLOTS:
                self.hidden_slots += 1
                return
            if pc == BARE and address == SP-8:
                return
            # Change the dispatch after the current receiver pointer read
            # and before fetching its vptr. This is a common data event.
            if self.replace and address == self.begin+32:
                vm.mem_write(self.objects, q(self.indirect))
            self.events.append(("r", address, size))
        else:
            self.events.append(("w", address, size, value & ((1 << (8*size))-1)))

    def callback(self, vm, *_):
        self.callbacks.append(self.registers())

    def denied(self, vm, kind, address, size, value, _):
        self.faults.append((kind, address, size))
        return False

    def registers(self):
        return {key: self.vm.reg_read(r) for key, r in REG.items() if key != "rip"}

    def run(self, rows, stop=None, *, replace=False):
        vm = self.vm
        vm.context_restore(self.base)
        self.events, self.callbacks, self.faults = [], [], []
        self.replace, self.hidden_slots = replace, 0
        self.begin = END - 32*(len(rows) + int(stop in ("receiver", "slot")))
        n = len(rows) + int(bool(stop))
        require(n > 0, "empty release fixture")
        vm.mem_write(self.owner+0x90, q(self.begin) + pack("<II", n, n))
        vm.mem_write(self.pool, bytes(16))
        vm.mem_write(SP-256, b"\xa5"*304)
        vm.mem_write(self.indirect+0x60, q(B+COUNTED))
        vm.mem_write(self.indirect+0x160, q(B+BARE))
        vtables = [B+t for t in TABLES] + [self.indirect, self.indirect+0x100, self.indirect]
        for index, table in enumerate(vtables):
            obj = self.objects + index*0x200
            vm.mem_write(obj, q(table) + bytes(0x1f8))
            vm.mem_write(obj+0xb4, pack("<I", 1 if index == RECURSIVE else n+5))
        for i, kind in enumerate(rows):
            vm.mem_write(self.begin + i*32, q(self.objects + kind*0x200))
        if stop == "receiver":
            vm.mem_write(END-32, q(END))
        elif stop == "slot":
            vm.mem_write(END-32, q(self.objects+0xe00))
            vm.mem_write(self.objects+0xe00, q(END-0x60))
        state = registers(Random(27144646))
        state.update(rsp=SP+40, rdi=self.owner, rsi=self.pool)
        for k, v in state.items():
            vm.reg_write(REG[k], v)
        try:
            vm.emu_start(B+ENTRY, 0, count=25000)
        except uc.UcError as error:
            if not stop or error.errno != uc.UC_ERR_READ_UNMAPPED:
                raise
        pc = vm.reg_read(REG["rip"]) - B
        if stop:
            require(self.faults == [(uc.UC_MEM_READ_UNMAPPED, END, 8)],
                    "fault boundary", stop, self.faults, pc)
        else:
            require(pc == DONE, "incomplete loop", rows, pc)
        return dict(state=self.registers(), events=self.events,
                    callbacks=self.callbacks, faults=self.faults,
                    residue=unpack_from("<Q", vm.mem_read(SP-8, 8))[0])


def vectors(stock, candidate):
    reference, actual = (Trace(img) for img in (stock, candidate))
    counters = dict(normal=0, faults=0, callbacks=0, stack_words=0,
                    immutable_reads_elided=0, replacements=0)

    def compare(rows, stop=None, replace=False):
        a, b = (test.run(rows, stop, replace=replace) for test in (reference, actual))
        for key in a:
            require(a[key] == b[key], "release divergence", rows, stop, key, a[key], b[key])
        counters["faults" if stop else "normal"] += 1
        counters["callbacks"] += len(a["callbacks"])
        counters["stack_words"] += sum(e[:3] == ("w", SP-8, 8) for e in a["events"])
        counters["immutable_reads_elided"] += reference.hidden_slots - actual.hidden_slots
        if rows:
            require(a["residue"] == B+RET, "release stack word")
        if replace:
            require(len(a["callbacks"]) == 1, "changed vptr not followed")
            counters["replacements"] += 1

    for length in range(4):
        for rows in product(range(5), repeat=length):
            if rows:
                compare(rows)
            for stop in ("row", "receiver", "slot"):
                compare(rows, stop)
    for n in (16, 17, 33, 64):
        compare((0,)*n)
        compare((0,)*n, "row")
    compare((RECURSIVE,))
    compare((0, RECURSIVE, 1, MUTABLE, 2))
    compare((0, 0), replace=True)
    return counters


def verify(stock, candidate):
    structure = shape(stock, candidate)
    return dict(structure=structure, differential=vectors(stock, candidate), proofs=induction())
