"""Independent counterexamples for unsupported paths and observable flags."""
from unittest import TestCase

from .register_machine import (Arena, State, code_at, compare, extend, inv,
                               mismatches, sign, walk, word)


def program(string):
    data=bytes.fromhex(string)
    return code_at(data,(0,len(data))),len(data)


class Model(TestCase):
    def test_both_successors(self):
        # CMP RAX,RDX, JGE outside, MOV EAX,ECX. The 32-bit destination
        # must clear the upper half even when the low words already agree.
        code,stop=program("48 39 d0 7d 04 89 c8")
        init=State.entry()
        taken=init.copy()
        taken.flags=compare("rax","rdx")
        through=taken.copy()
        through.gpr["rax"]=extend("((_ extract 31 0) rcx)",32)
        cond="(bvsge rax rdx)"
        cases={stop+2:(cond,taken),stop:(inv(cond),through)}
        with Arena() as arena:
            states=walk(arena,code,0,cases,init)
            self.assertEqual([p.stop for p in states],[stop+2,stop])
            arena.check("full",mismatches(states,cases))
            arena.check("missing edge",mismatches(states[:1],cases),"sat")
            through.gpr["rax"]="rcx"
            arena.check("upper half",mismatches(states,cases),"sat")

    def test_shift_and_pc_relative(self):
        code,stop=program("48 d1 ee 70 07 4c 8d 1d f0 ff ff ff")
        # Both paths reach the same memory-free cut. R11 is overwritten
        # iff the original sign was clear. MOV/LEA cannot destroy OF.
        expected=State.entry()
        expected.gpr.update(rsi=f"(bvlshr rsi {word(1)})",
                            r11=f"(ite {sign('rsi')} r11 (bvsub base {word(4)}))")
        expected.flags=dict(of=sign("rsi"))
        with Arena() as arena:
            states=walk(arena,code,0,{stop},State.entry())
            self.assertEqual(len(states),2)
            cases={stop:("true",expected)}
            arena.check("common PC",mismatches(states,cases))
            expected.flags["of"]="false"
            arena.check("lost sign",mismatches(states,cases),"sat")

    def test_refuse_incomplete_semantics(self):
        for data in ("48 8b 07","48 89 07","ff e0","eb fe","50","48 d1 ee 70 02 ff e0"):
            instructions,stop=program(data)
            with self.subTest(data=data),Arena() as arena,self.assertRaises(ValueError):
                walk(arena,instructions,0,{stop},State.entry())
        # SHR by two does not define OF. A fresh decision cannot use it.
        instructions,stop=program("48 c1 ee 02 70 00")
        with Arena() as arena,self.assertRaisesRegex(ValueError,"unmodelled flag"):
            walk(arena,instructions,0,{stop},State.entry())
