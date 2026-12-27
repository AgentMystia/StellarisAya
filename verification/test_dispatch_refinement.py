"""Self-contained tests of the observer. ELF comparisons use dispatch_refinement's CLI."""
import unittest

from . import dispatch_refinement as d


class Observer(unittest.TestCase):
    def test_publication_after_load(self):
        # Two tiny synthetic readers distinguish an already loaded value
        # from a second read of the same object. Neither supplies the oracle
        # for an actual game routine.
        machine = d.Trace(b"", {}, {})
        setup = {d.CHILD: 1}
        update = (d.CHILD, d.CHILD, d.q(2))
        for offset, program, result in ((0, b"\x8a\x07\xc3", 1),
                                        (16, b"\x8a\x07\x8a\x07\xc3", 2)):
            entry = d.ALWAYS + offset
            machine.uc.mem_write(d.B+entry, program)
            self.assertEqual(machine.run(entry, d.CHILD, setup, change=update), ["return", result])
            self.assertEqual(machine.reads, [(d.CHILD, 1, n) for n in range(1, result+1)])
        with self.assertRaisesRegex(ValueError, "missed publication"):
            machine.run(d.ALWAYS, d.CHILD, setup, change=(d.PREV, d.CHILD, d.q(2)))

    def test_stack_and_fault_observer(self):
        machine = d.Trace(b"", {}, {})
        # CALL next+1, RET, RET. The nested call returns to the first RET.
        machine.uc.mem_write(d.B+d.ALWAYS, b"\xe8\x01\x00\x00\x00\xc3\xc3")
        machine.run(d.ALWAYS, d.CHILD, {}, room=8)
        self.assertEqual(machine.writes, [(-8, 8, d.B+d.ALWAYS+5)])
        self.assertEqual(machine.residue, d.q(d.B+d.ALWAYS+5))
        self.assertEqual(machine.run(d.ALWAYS, d.CHILD, {}, room=0),
                         ["stack_fault", hex(d.ALWAYS), -8, 8])

    def test_page_boundary_inputs(self):
        for n in range(187):
            _, _, data = d.truncated(n)
            self.assertEqual(data[d.PREV+0x78], d.LIMIT-n)
            if n:
                self.assertEqual(data[d.LIMIT-n], d.q(d.B+d.GUI)[:n])
        for n in (3910, 3911):
            _, _, data = d.graphical(d.GUI, 1, offset=n)
            self.assertEqual(data[d.CHILD+n+185], 1)
            self.assertEqual((d.CHILD+n+185) >> 12, (d.CHILD >> 12) + (n == 3911))

    def test_candidate_cannot_supply_the_oracle(self):
        with self.assertRaisesRegex(ValueError, "baseline"):
            d.verify(b"unknown", b"unknown")
