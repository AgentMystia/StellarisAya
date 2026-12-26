"""Counterexamples for forwarding, partial writes and private frame bytes."""
from pathlib import Path
import sys
import unittest

if __package__:
    from . import return_flow as flow
else:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    import return_flow as flow


def ins(code,pc=0):
    return next(flow.dis.disasm(bytes.fromhex(code),pc,count=1))


class Flow(unittest.TestCase):
    def test_store_reload_and_byte_use(self):
        def apply(code,dirty,pc=0):
            return flow.stack_step(ins(code,pc),dirty,set())
        high = flow.RAX-flow.AL
        v = apply("89442418",high,0xE0D823)
        self.assertEqual(v-high,{("rsp",b) for b in range(0x19,0x1c)})
        v = apply("31c0",v)
        self.assertEqual(apply("807c241800",v),v)
        with self.assertRaises(ValueError):
            apply("807c241900",v)
        reloaded = apply("8b5c2418",v)
        self.assertEqual(reloaded-v,{"rbx.1","rbx.2"})
        with self.assertRaises(ValueError):
            apply("85db",reloaded)
        self.assertFalse(apply("89442418",v))

    def test_partial_overwrite(self):
        v = flow.stack_step(ins("50"),flow.RAX,set())
        updated = flow.stack_step(ins("c644240700"),v,set())
        self.assertIn(("rsp",6),updated)
        self.assertNotIn(("rsp",7),updated)
        with self.assertRaises(ValueError):
            flow.stack_step(ins("4883c404"),updated,set())
        self.assertEqual(flow.stack_step(ins("4883c408"),updated,set()),flow.RAX)

    def test_sbb_does_depend_on_carry(self):
        self.assertFalse(flow.step(ins("19c0"),flow.RAX))
        with self.assertRaises(ValueError):
            flow.step(ins("19c0"),{"flags"})
        with self.assertRaises(ValueError):
            flow.step(ins("19c8"),flow.RAX)

    def test_nested_call_and_one_sided_kill(self):
        def classify(code):
            data = bytes.fromhex(code)
            return flow.prefix(lambda pc:flow.code_at(data,pc),0,flow.AL)
        self.assertEqual(classify("31c0 c3"),set())
        self.assertEqual(classify("7402 31c0 c3"),{"return"})
        self.assertEqual(classify("84c0 c3"),{"input"})
        self.assertEqual(classify("e800000000 31c0 c3"),{"nested"})

    def test_recursive_return_facts_grow(self):
        a = object.__new__(flow.Analysis)
        a.todo,a.summary,a.branches = flow.deque(),{},set()
        a.parents = {10:[(101,"e9"),(202,"e8")],20:[(102,"0xeb")]}
        a.frame = {101:20,102:10}.__getitem__
        calls = []
        a.follow = lambda pc,v:calls.append((pc,v))
        a.propagate([(10,flow.AL),(20,flow.RAX-flow.AL)])
        self.assertEqual(a.summary,{10:flow.RAX,20:flow.RAX})
        self.assertEqual(calls,[(202,flow.AL),(202,flow.RAX)])


if __name__=="__main__":
    unittest.main()
