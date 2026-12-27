"""Prove the in-place mismatch edge at the real comparison in 27144646.

The result of bcmp for different lengths is left completely unconstrained.
The call itself must obey its ordinary ABI on accessible, live strings. In
particular an interposed bcmp with side effects is not an interchangeable
implementation. No invariant on the owner's membership rows is required.
"""
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
import random
import struct

from capstone import CS_GRP_CALL, CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM
from elftools.elf.elffile import ELFFile
import unicorn as uc

from patcher import ORIGINAL
from . import blocks, contracts, fixed_predicates, ordered_flow, postcall, residual_cases
from .blocks import B, DUMMY, END, HEAP, REG, SP, q
from .root_flow import require, take

DIS = postcall.dis
START, SLOT, AFTER, END_PC = 0x1076110, 0x107620F, 0x1076213, 0x10762D3
NEXT, MATCH, MISS = 0x10761F7, 0x1076230, 0x1076240


def prove():
    # SUB sets the unsigned-above condition used to select the minimum.
    # The first CMOV is 64 bit, the second writes a 32-bit destination.
    # TEST after the latter only consumes its low dword.
    common = """
    (reset) (set-logic QF_BV)
    (declare-const actual (_ BitVec 64))
    (declare-const key (_ BitVec 64))
    (declare-const answer (_ BitVec 32))
    (define-fun d () (_ BitVec 64) (bvsub actual key))
    (define-fun cmova () (_ BitVec 64) (ite (bvugt actual key) key actual))
    (define-fun low () (_ BitVec 64)
      (ite (bvslt d #xffffffff80000001) #xffffffff80000000 d))
    (define-fun sat32 () (_ BitVec 32)
      (ite (bvsge low #x000000007fffffff) #x7fffffff ((_ extract 31 0) low)))
    (define-fun prefix () Bool (or (= cmova (_ bv0 64)) (= answer #x00000000)))
    (define-fun stock () Bool (and prefix (= sat32 #x00000000)))
    (define-fun taken () Bool (distinct d (_ bv0 64)))
    (define-fun replacement () Bool
      (and (not taken) (or (= actual (_ bv0 64)) (= answer #x00000000))))
    """
    claims = {
        "full_length_test": "(xor taken (distinct actual key))",
        "clamp": "(xor (= sat32 #x00000000) (= d (_ bv0 64)))",
        "suppressed_result": "(and taken stock)",
        "preserved_arguments": "(and (not taken) (distinct cmova actual))",
        "match": "(xor stock replacement)",
        "negative_low_word": "(and prefix taken (= ((_ extract 31 0) d) #x00000000))",
        "negative_prefix_only": "(and prefix taken (distinct cmova (_ bv0 64)))",
        "negative_no_bcmp": "(and (not taken) (not stock))",
    }
    answers = {}
    solver = fixed_predicates.Solver()
    try:
        for name, query in claims.items():
            text = common + f" (assert {query}) (check-sat)"
            answer = solver.run(solver.ctx, text.encode()).decode().strip()
            require(answer == ("sat" if name.startswith("negative_") else "unsat"),
                    "length obligation", name, answer)
            answers[name] = answer
    finally:
        solver.close()
    return answers


def replacement(code):
    ins = list(DIS.disasm(code, SLOT))
    require(len(code)==4 and [(i.mnemonic,i.op_str) for i in ins] ==
            [("jne", hex(NEXT)), ("nop", "")], "mismatch edge")


def original_loop(raw):
    require(take(DIS, raw, SLOT, "cmova rdx, rbp") == AFTER, "original minimum")
    require(take(DIS, raw, 0x10761D0,
                 "cmp r15, -0x7fffffff", "mov rax, 0xffffffff80000000", "cmovl r15, rax",
                 "cmp r15, 0x7fffffff", "mov eax, 0x7fffffff", "cmovge r15d, eax",
                 "test r15d, r15d", "je 0x1076230") == NEXT, "clamp continuation")
    require(take(DIS, raw, NEXT,
                 "add r12, 1", "cmp rbx, r12", "je 0x1076240", "mov r14, qword ptr [r13 + r12*8]",
                 "mov rdx, qword ptr [r14 + 0x28]", "mov r15, rdx", "sub r15, rbp") == SLOT,
            "loop back edge")
    require(take(DIS, raw, AFTER,
                 "test rdx, rdx", "je 0x10761d0", "mov rdi, qword ptr [r14 + 0x20]",
                 "mov rsi, qword ptr [rsp + 0x60]", "call 0x8023e0", "test eax, eax",
                 "jne 0x10761f7", "jmp 0x10761d0", "nop dword ptr [rax]") == MATCH,
            "byte comparison")
    require(take(DIS, raw, 0x10761B7,
                 "mov r13, qword ptr [rax + 0x40]", "mov rax, qword ptr [rsp + 0x30]",
                 "mov qword ptr [rsp + 0x60], rax", "mov rbp, qword ptr [rsp + 0x38]",
                 "xor r12d, r12d", "jmp 0x1076200", "nop") == 0x10761D0, "first row")


def instruction_contract(raw, candidate):
    # No branch can enter between the flag producer and the new consumer.
    require(raw[START:SLOT] == candidate[START:SLOT] and
            raw[AFTER:END_PC] == candidate[AFTER:END_PC], "foreign edit in name loop")
    original_loop(raw)
    replacement(candidate[SLOT:AFTER])
    for img in (raw, candidate):
        ordered_flow.consumer(DIS, img)
        residual_cases.entry(img)
        seq = list(DIS.disasm(img[START:END_PC], START))
        require(seq[-1].address + seq[-1].size == END_PC, "enclosing routine")
        for i in seq:
            if i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL):
                target = i.operands[0]
                if target.type == X86_OP_IMM:
                    require(not 0x1076200 < target.imm < AFTER, "entry in length test")
    # At NEXT the original may have called bcmp or reached the clamp.
    # Poison every caller-save and R15, and check their use up to RET.
    @lru_cache(maxsize=None)
    def decode(pc):
        require(START <= pc < END_PC, "left enclosing routine", hex(pc))
        return next(DIS.disasm(candidate[pc:pc+15], pc, count=1))

    changed = postcall.VOLATILE | contracts.units("r15")
    # A subsequent bcmp returns a new, specified EAX. Its other outputs
    # can be arbitrary, including the case of unmodified input registers.
    reachable, calls, _, returns = postcall.walk(decode, [(NEXT, changed)], "arbitrary")
    require(set(returns) == {0x10762D2} and not any(returns.values()), "escape from name loop")
    require(0x107624D in calls and 0x1076221 in calls, "call coverage")
    paths = {"instructions": len(reachable), "calls": sorted(map(hex, calls))}
    # A skipped CALL may leave an older return PC at RSP-8. The next
    # native comparison (if any) or validity call overwrites it before
    # the loop can publish an answer, free the key or return.
    take(DIS, candidate, 0x1076247, "mov rax, qword ptr [r14]", "mov rdi, r14",
         "call qword ptr [rax + 0x10]")
    return paths


class Publication(blocks.Guest):
    """One modeled external publication at a common program point."""
    OWNER = HEAP + 0x200
    TABLE = HEAP + 0x400
    ROW = HEAP + 0x600
    REAL = HEAP + 0x800
    NULL = HEAP + 0x900
    OBJECT = HEAP + 0x1000
    SECOND = HEAP + 0x1100

    def __init__(self, image):
        super().__init__(image)
        self.configure("rarity")
        self.uc.hook_add(uc.UC_HOOK_CODE, self.publish, begin=B+0x1076247, end=B+0x1076247)
        self.uc.hook_add(uc.UC_HOOK_CODE, self.comparison, begin=B+0x8023E0, end=B+0x8023E0)
        self.uc.hook_add(uc.UC_HOOK_MEM_READ, self.observe, begin=self.OWNER+0x29C,
                         end=self.OWNER+0x29F)

    def comparison(self, vm, *_):
        self.calls.append(vm.reg_read(REG["rdx"]))

    def publish(self, vm, *_):
        self.events.append("publish")
        vm.mem_write(self.OWNER+0x29C, struct.pack("<I", self.count))

    def observe(self, vm, *_):
        self.events.append("owner")

    def run_case(self, first=b"foo", second=b"foo", *, initial=0, final=1, disabled=0, member=0):
        self.events, self.calls, self.count = [], [], final
        m = self.uc.mem_write
        m(HEAP+0x40, q(self.TABLE))
        m(self.TABLE, q(self.OBJECT)+q(self.SECOND))
        m(self.OWNER+0x290, q(self.ROW)+struct.pack("<II", 1, initial))
        m(self.ROW+8, q((self.OBJECT, self.SECOND)[member]))
        m(self.REAL+16, q(B+0x118E730))
        m(self.NULL+16, q(B+0xA34FE0))
        m(DUMMY, q(self.NULL))
        for j, (record, name) in enumerate(((self.OBJECT, first), (self.SECOND, second))):
            m(record, q(self.REAL))
            m(record+32, q(record+128)+q(len(name)))
            m(record+128, name+b"\x00")
            m(record+0x71, bytes([disabled if not j else 0]))
        m(END-3, b"foo")
        m(SP+0x30, q(END-3)+q(3))
        m(SP+0x18, q(self.OWNER))
        m(SP+15, bytes([2,13,0,0,0]))
        m(SP-8, q(0x12345678))
        regs = blocks.registers(random.Random(27144646))
        regs.update(rax=HEAP, rbx=2)
        ip = self.run(regs)
        require(ip == 0x107627B and self.uc.reg_read(REG['rsp']) == SP, "name cleanup")
        selected = self.uc.reg_read(REG["r14"])
        winner = {DUMMY:"null", self.OBJECT:"first", self.SECOND:"second"}[selected]
        return dict(winner=winner, again=self.uc.reg_read(REG["rbx"]) & 255,
                    result=int.from_bytes(self.uc.mem_read(SP+16, 4), "little"),
                    return_word=hex(int.from_bytes(self.uc.mem_read(SP-8,8),"little")-B),
                    events=self.events, bcmp=self.calls)


def publications(raw, candidate, previous=None):
    before, after = Publication(raw), Publication(candidate)
    tested, saved = 0, 0
    for first in (b"", b"fo", b"foo", b"FOO", b"foobar"):
        for initial in (0, 1):
            for final in (0, 1):
                for disabled in (0, 1, 2):
                    for member in (0, 1):
                        row = dict(initial=initial, final=final, disabled=disabled, member=member)
                        x, y = (g.run_case(first, **row) for g in (before, after))
                        xb, yb = x.pop("bcmp"), y.pop("bcmp")
                        require(x == y and x["events"][0]=="publish", "publication", row)
                        expected = xb[1:] if first and len(first)!=3 else xb
                        require(yb == expected, "unexpected comparison", xb, yb)
                        saved += len(xb)-len(yb)
                        tested += 1
    example = dict(original=before.run_case(), current=after.run_case())
    if previous is not None:
        example["v20"] = Publication(previous).run_case()
        require(example["v20"]["again"] == 1 and example["original"]["again"] == 0,
                "old empty-owner control")
    return dict(cases=tested, omitted_comparisons=saved, empty_to_nonempty=example)


def verify(raw, candidate, previous=None, *, count=8192, seed=462202612):
    from patcher import V20
    require(sha256(raw).hexdigest() == ORIGINAL, "wrong original")
    require(previous is None or sha256(previous).hexdigest() == V20, "wrong control")
    paths = instruction_contract(raw, candidate)
    elf = ELFFile(BytesIO(raw))
    # Check the PLT binding and the width contracts on both continuations.
    reports = [postcall.analyze(x, {"rarity":blocks.patch.SITES["rarity"]})
               for x in (raw, candidate)]
    calls = residual_cases.hierarchy(raw, elf)
    require(len(calls)==30, "caller count")
    return dict(paths=paths, obligations=prove(), calls=calls, postcall=reports,
                publications=publications(raw, candidate, previous),
                differential=blocks.test_names([blocks.Guest(x) for x in (raw,candidate)], count, seed),
                seed=seed, requested=count)
