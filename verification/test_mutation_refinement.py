"""Checks which can be repeated without either private executable."""
from collections import Counter
from math import isqrt
from struct import pack
import unittest

import capstone as cs

from . import mutation_refinement_roots as roots, mutation_refinement_release as release


def decoded(raw, base):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = list(md.disasm(raw, base))
    if sum(op.size for op in ins) != len(raw):
        raise ValueError("incomplete code block")
    return ins


class RootRefinement(unittest.TestCase):
    def test_exit_and_division_proofs(self):
        proofs = roots.induction()
        self.assertEqual(Counter(proofs.values()), {"unsat": 22, "sat": 4})
        self.assertEqual(proofs["all terminal CMP flags"], "unsat")
        self.assertEqual(proofs["monotone before termination"], "unsat")
        bounds = roots.bounds()
        self.assertEqual(bounds["positive_shifted"], 6)
        self.assertEqual(bounds["high"], 64)
        self.assertGreater(bounds["denominators"][-1], roots.ROOT_LIMIT)

    def test_terminal_state(self):
        self.assertEqual(roots.terminal(255), (15, 32, 16))
        self.assertEqual(roots.compare_flags(16, 15), 0x10)
        self.assertEqual(roots.compare_flags(15, 15), 0x44)
        self.assertIsNone(roots.terminal(roots.MASK))
        self.assertIsNone(roots.terminal(roots.MASK-1))
        self.assertEqual(roots.terminal(roots.MASK-2), (roots.MASK, 2, 1))
        self.assertGreaterEqual(roots.terminal(roots.SIGN)[0], roots.SIGN)

    def test_positive_samples(self):
        def descent(n, y):
            count = 1
            while True:
                total = y + n // y
                after = total // 2
                if after >= y:
                    return count, (y, total, after)
                y = after
                count += 1
        samples = roots.examples()
        self.assertEqual(len(samples), 552)
        for n in samples:
            if not 2 <= n < roots.SIGN:
                continue
            p = 1 << ((n.bit_length()+1)//2)
            slow_count, slow = descent(n, n//2)
            fast_count, fast = descent(n, (p+n//p)//2)
            self.assertEqual(fast, slow)
            self.assertEqual(slow, roots.terminal(n))
            self.assertEqual(fast[0], isqrt(n))
            self.assertLessEqual(fast_count, min(6, slow_count))

    def test_seed_instructions(self):
        for base in (0x5910020, 0x5910fe0):
            for reg in ("rcx", "rdi"):
                end = 0x1c2c709
                ins = decoded(roots.seed_block(base, end, reg), base)
                self.assertEqual(ins[0].op_str, "rdx, " + reg)
                self.assertEqual(ins[2].operands[0].imm, base+0x2c)
                self.assertEqual([i.operands[0].imm for i in ins if i.mnemonic == "jmp"],
                                 [end, end])
                self.assertFalse(any(op.type == cs.CS_OP_MEM for i in ins for op in i.operands))
                self.assertEqual(ins[12].op_str, "rcx, rsi")


class ReleaseRefinement(unittest.TestCase):
    def test_unbounded_offset(self):
        checks = release.induction()
        self.assertEqual(Counter(checks.values()), {"unsat": 8, "sat": 3})
        self.assertEqual(checks["address_truncation"], "sat")

    def test_unknown_dispatch_and_stack(self):
        base = 0x5910060
        ins = decoded(release.expected_block(base), base)
        # Check the three absolute vptr tests, the return word and every branch.
        self.assertEqual([i.address+i.size+i.disp for i in ins if i.mnemonic == "lea"],
                         [release.TABLES[0], release.RET, *release.TABLES[1:]])
        self.assertEqual([i.operands[0].imm for i in ins if i.group(cs.CS_GRP_JUMP)],
                         [base+0x30, base, release.DONE, base+0x13, base+0x13,
                          release.MISS, release.MISS])
        self.assertEqual([i.op_str for i in ins if i.mnemonic != "lea" and
                          any(op.type == cs.CS_OP_MEM for op in i.operands)],
                         ["rdi, qword ptr [r12 + rbx]", "rax, qword ptr [rdi]",
                          "qword ptr [rsp - 8], rsi"])
        self.assertEqual(ins[7].op_str, "rsi, r15")
        self.assertEqual(ins[9].op_str, "r13, rbx")

    def test_noncanonical_redirect(self):
        self.assertEqual(roots.redirect(b"\xe9"+pack("<i", 42)+b"\x90", 0, 6), 47)
        with self.assertRaisesRegex(ValueError, "padding"):
            roots.redirect(b"\xe9"+pack("<i", 42)+b"\x50", 0, 6)
