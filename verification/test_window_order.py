"""Failure witnesses for proposed rewrites of the 0x360da30 window loop."""
from hashlib import sha256
from pathlib import Path
from random import Random
import unittest

import unicorn as uc

from patcher import ORIGINAL
from .blocks import B, REG, HEAP, SP, registers, q
from .compact_roots import DIS
from .root_flow import take


STOCK = Path(__file__).resolve().parents[3]/"bootstrap/stellaris"
PAD, ADV, SLOT, FIRST, SECOND = 0x360da22, 0x360da30, 0x360da39, 0x360da3d, 0x360da43
DONE, CLEAR = 0x360da8a, 0x3617760
TOP, ROW, NEXT, TABLE, BASE = (HEAP+x for x in (4096, 0x220, 0x340, 0x500, 0x800))
CALL1, CALL2 = 0x360df00, 0x360df10


@unittest.skipUnless(STOCK.exists(), "Original Linux 27144646 executable required")
class WindowOrder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = STOCK.read_bytes()
        if sha256(cls.raw).hexdigest() != ORIGINAL:
            raise ValueError("wrong stock image")
        take(DIS, cls.raw, ADV, "add r13, 8", "cmp rbp, r13", f"je {DONE:#x}",
             "mov rbx, qword ptr [r15 + r13]", "cmp byte ptr [rbx + 8], 0", f"jne {ADV:#x}",
             "cmp byte ptr [rbx + 9], 0", f"je {ADV:#x}")
        take(DIS, cls.raw, CLEAR, "mov al, byte ptr [rdi + 0xb]",
             "mov byte ptr [rdi + 0xb], 0", "ret")

    def run_case(self, case, edit="stock"):
        vm = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
        vm.ctl_exits_enabled(True)
        vm.ctl_set_exits([B+DONE])
        for addr in (SLOT, CLEAR):
            p = addr & ~4095
            vm.mem_map(B+p, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
            vm.mem_write(B+p, self.raw[p:p+4096])
        vm.mem_map(HEAP, 4096)
        vm.mem_map(SP & ~4095, 4096)
        vm.mem_write(B+CALL1, b"\xc3")
        vm.mem_write(B+CALL2, b"\xb0\x01\xc3")
        vm.mem_write(TABLE+0x40, q(B+CALL1))
        vm.mem_write(TABLE+0xd8, q(B+CALL2))
        vm.mem_write(SP, q(0)+q(HEAP+32))
        active = case in ("publish", "lowbyte")
        ptr = {"first": TOP-8, "second": TOP-9, "adjacent": TOP-9}.get(case, NEXT)
        base = TOP-8 if case == "slot" else BASE
        vm.mem_write(base, q(ROW))
        if case != "slot":
            vm.mem_write(base+8, q(ptr))
        vm.mem_write(ROW, q(TABLE)+bytes([0 if active else 1, 1, 0, 1])+bytes(4)+b"\x09")
        vm.mem_write(NEXT, q(TABLE)+bytes([0, 1, 0, 0]))
        if case in ("second", "adjacent"):
            vm.mem_write(TOP-1, bytes([int(case == "adjacent")]))
        state = registers(Random(27144646)) | dict(r13=0, rbp=16, r15=base, rax=0, eflags=0x246)
        if case == "adjacent":
            state.update(r13=8, rbx=ROW, eflags=0x212)
        for k, v in state.items():
            vm.reg_write(REG[k], v)
        events, calls = [], []

        def observe(v, kind, addr, size, value, _):
            events.append((kind, addr, size))

        def fault(v, kind, addr, size, value, _):
            events.append((kind, addr, size))
            return False

        def callback(v, pc, size, _):
            ret = int.from_bytes(v.mem_read(SP-8, 8), "little")
            calls.append((pc-B, ret-B, v.reg_read(REG["rdi"])))
            if pc == B+CALL1 and case == "publish":
                v.mem_write(BASE+8, q(TOP-8))

        vm.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, observe)
        vm.hook_add(uc.UC_HOOK_MEM_INVALID, fault)
        for pc in (CALL1, CALL2, CLEAR):
            vm.hook_add(uc.UC_HOOK_CODE, callback, begin=B+pc, end=B+pc)
        if edit == "drop-bound":
            vm.mem_write(B+ADV+4, b"\x90"*5)
        if edit == "wide":
            vm.mem_write(B+FIRST, bytes.fromhex("0f b7 43 08"))  # MOVZX EAX,word [RBX+8]
        if edit == "compare-al":
            vm.mem_write(B+FIRST, bytes.fromhex("38 43 08 90"))
        if edit == "copy":
            # Only the three reads through the first fault are tested.
            # Give the clone exactly the original 2nd row's starting state.
            prefix = bytearray(self.raw[SLOT:SECOND+4])
            prefix[9] = (ADV-(PAD+10)) & 255
            self.assertEqual(PAD+len(prefix), ADV)
            vm.mem_write(B+PAD, bytes(prefix))

            def redirect(v, pc, size, _):
                if v.reg_read(REG["r13"]) == 8:
                    v.reg_write(REG["rip"], B+PAD)

            vm.hook_add(uc.UC_HOOK_CODE, redirect, begin=B+SLOT, end=B+SLOT)
        try:
            vm.emu_start(B+SLOT, 0, count=200)
            self.assertEqual(vm.reg_read(REG["rip"]), B+DONE)
        except uc.UcError as exc:
            self.assertEqual(exc.errno, uc.UC_ERR_READ_UNMAPPED)
        return {k: vm.reg_read(v) for k, v in REG.items()}, events, calls

    def test_duplicated_lane_fault_pc(self):
        for case, pc in (("slot", SLOT), ("first", FIRST), ("second", SECOND)):
            original, events, _ = self.run_case(case)
            copy, changed, _ = self.run_case(case, "copy")
            self.assertEqual(events, changed)
            self.assertEqual(original["rip"], B+pc)
            self.assertEqual(copy, original | {"rip": B+PAD+pc-SLOT})

    def test_guaranteed_second_slot_still_needs_flags(self):
        original, events, _ = self.run_case("slot")
        fast, altered, _ = self.run_case("slot", "drop-bound")
        self.assertEqual(events, altered)
        self.assertEqual(original["rip"], B+SLOT)
        self.assertEqual(original["eflags"] & 16, 16)
        self.assertEqual(fast, original | {"eflags": original["eflags"]-16})

    def test_first_flag_can_skip_an_inaccessible_second(self):
        self.assertEqual(self.run_case("adjacent")[0]["rip"], B+DONE)
        self.assertEqual(self.run_case("adjacent", "wide")[0]["rip"], B+FIRST)

    def test_callback_publication_and_return_words(self):
        original, events, calls = self.run_case("publish")
        self.assertEqual(calls, [(CALL1, 0x360da57, ROW), (CALL2, 0x360da6e, ROW),
                                 (CLEAR, 0x360da7a, ROW)])
        self.assertEqual(original["rip"], B+FIRST)
        self.assertEqual(original["rbx"], TOP-8)
        self.assertEqual(events[-2:], [(uc.UC_MEM_READ, BASE+8, 8), (uc.UC_MEM_READ_UNMAPPED, TOP, 1)])

    def test_al_is_not_permanently_zero(self):
        self.assertEqual(len(self.run_case("lowbyte")[2]), 6)
        self.assertEqual(len(self.run_case("lowbyte", "compare-al")[2]), 3)
