"""Sixteen ordered reads and an explicit last-lane regression."""
import unittest

from . import scan_refinement as scans
from . import ordered_scan_hybrid as hybrid


class Ordered16(unittest.TestCase):
    def test_projection_rejects_a_cross_arm_jump(self):
        # The split is structural. Even an infeasible edge into another
        # group's body needs a separate proof before that arm can be removed.
        body = (("test",), ("jne", 10), ("cmp", "l", 32), ("jb", 7),
                ("sub", "l", 32), ("jmp", 8), ("jmp", "hit"),
                ("cmp", "l", 16), ("jmp", 4), ("jmp", "miss"),
                ("read", 0), ("je", "hit"), ("add", "p", 4),
                ("cmp", "l", "p"), ("jne", 10), ("jmp", "miss"))
        with self.assertRaisesRegex(ValueError, "cross-arm edge"):
            hybrid.project(body, 8, 4)
        with self.assertRaisesRegex(ValueError, "group dispatch"):
            hybrid.project(body, 16, 4)

    def test_last_lane(self):
        spec = scans.Inputs("rsi", "rax", "rcx", "edx", 4, 1)
        group = 16
        size = spec.width * group
        tail = 5 + 2 * group + 6
        exits = tail + 6
        program = [("test",), ("jne", tail), ("cmp", "l", size), ("jb", tail),
                   ("sub", "l", size)]
        for lane in range(group):
            program.extend([("read", 4 * lane), ("je", exits + 3 * lane)])
        program.extend([("add", "p", size), ("cmp", "p", "l"), ("jbe", 5),
                        ("lea", "l", size), ("cmp", "l", "p"), ("je", "miss"),
                        ("read", 0), ("je", "hit"), ("add", "p", 4),
                        ("cmp", "l", "p"), ("jne", tail), ("jmp", "miss")])
        for lane in range(group):
            program.extend([("lea", "p", 4 * lane), ("lea", "l", size), ("jmp", "hit")])
        self.assertEqual(scans.prove(program, spec, arbitrary=True), 18)
        program[-3] = ("lea", "p", 56)
        with self.assertRaisesRegex(ValueError, "invalid step"):
            scans.prove(program, spec, arbitrary=True)
